use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, ChildStdout, ExitStatus};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::{
    worker_io::{read_envelope, write_envelope},
    SessionError, WorkerEnvelope, WorkerRequest, WorkerResponse,
};

pub(crate) struct WorkerAttempt {
    child: Arc<Mutex<Child>>,
    retained_by_supervisor: bool,
    supervisor_channel: Option<UnixStream>,
    capability_channel: Option<(UnixDatagram, [u8; 32])>,
    direct_probe: Option<DirectProbeListener>,
    capability_sent_identity: Option<crate::AttemptCancelIdentity>,
    fixture_supervisor_transport: Option<FixtureSupervisorTransportHandle>,
    pending_writer: Option<(ChildStdin, WorkerRequest)>,
    writer: Option<JoinHandle<()>>,
    writer_rx: Option<Receiver<Result<(), SessionError>>>,
    reader: Option<JoinHandle<()>>,
    reader_rx: Receiver<Result<WorkerEnvelope<WorkerResponse>, SessionError>>,
    reader_cancel_tx: mpsc::Sender<Result<WorkerEnvelope<WorkerResponse>, SessionError>>,
}

#[derive(Debug)]
pub(crate) struct FixtureSupervisorTransportHandle {
    reader: File,
    writer: File,
}

impl FixtureSupervisorTransportHandle {
    pub(crate) fn send_request(
        &mut self,
        request: crate::WorkerControlRequest,
    ) -> Result<(), SessionError> {
        crate::write_control_request(&mut self.writer, request)
    }

    pub(crate) fn read_request(
        &mut self,
    ) -> Result<crate::WorkerEnvelope<crate::WorkerControlRequest>, SessionError> {
        crate::read_control_request(&mut self.reader)
    }
}

impl WorkerAttempt {
    #[cfg(test)]
    pub(crate) fn fixture_sent_capability(
        child: Arc<Mutex<Child>>,
        socket: UnixDatagram,
        identity: crate::AttemptCancelIdentity,
    ) -> Self {
        let (reader_cancel_tx, reader_rx) = mpsc::channel();
        Self {
            child,
            retained_by_supervisor: false,
            supervisor_channel: None,
            capability_channel: Some((socket, [6; 32])),
            direct_probe: None,
            capability_sent_identity: Some(identity),
            fixture_supervisor_transport: None,
            pending_writer: None,
            writer: None,
            writer_rx: None,
            reader: None,
            reader_rx,
            reader_cancel_tx,
        }
    }

    /// This is intentionally fail-closed until PrepareCapability and proof of
    /// confirmed transfer/disposal are connected to the worker and probe.
    pub(crate) fn gate_direct_probe_after_scope(
        &mut self,
        session_pid: u32,
        expected_uid: u32,
        deadline: Instant,
        cancel: &crate::AttemptCancelState,
        revalidate: impl FnOnce() -> Result<(), SessionError>,
    ) -> Result<(), SessionError> {
        let Some(endpoint) = self.direct_probe.as_ref() else {
            return Ok(());
        };
        let _address = &endpoint.name;
        let peer = endpoint.wait_exact(session_pid, expected_uid, deadline, cancel)?;
        let pinned_probe = LiveProbePidfd::open(session_pid)?;
        revalidate()?;
        pinned_probe.require_live()?;
        verify_direct_peer(&peer, session_pid, expected_uid)?;
        // These checks can only reject; the full deployment/containment proof
        // and production authorization remain unavailable below.
        verify_effective_selinux_probe_preconditions(session_pid)?;
        pinned_probe.require_live()?;
        // Revalidation against persisted scope and process identity is not yet
        // available. This gate fails closed before any descriptor is sent.
        let authorization = require_live_scope_transfer_authorization()?;
        transfer_and_confirm_direct_probe(peer, authorization, cancel, &endpoint.binding, session_pid, deadline)?;
        // Even confirmation does not prove safe disposal or enable production.
        Err(SessionError::WorkerRecoveryIncomplete)
    }

    pub(crate) fn has_direct_probe(&self) -> bool {
        self.direct_probe.is_some()
    }

    pub(crate) fn child_id(&self) -> u32 {
        self.child.lock().expect("worker child lock").id()
    }

    pub(crate) fn is_alive(&mut self) -> Result<bool, SessionError> {
        Ok(self
            .child
            .lock()
            .map_err(|_| SessionError::WorkerIoFailed)?
            .try_wait()
            .map_err(|_| SessionError::WorkerIoFailed)?
            .is_none())
    }

    pub(crate) fn shared_child(&self) -> Arc<Mutex<Child>> {
        Arc::clone(&self.child)
    }

    pub(crate) fn abort_hook(&self) -> crate::attempt_cancel::AbortHook {
        let child = Arc::clone(&self.child);
        let reader_tx = self.reader_cancel_tx.clone();
        Arc::new(move || {
            if let Ok(mut guard) = child.lock() {
                if matches!(guard.try_wait(), Ok(None)) {
                    let _ = guard.kill();
                }
            }
            let _ = reader_tx.send(Err(SessionError::LoginCancelled));
        })
    }

    pub(crate) fn retain_by_supervisor(&mut self) {
        self.retained_by_supervisor = true;
    }

    pub(crate) fn take_supervisor_channel(&mut self) -> UnixStream {
        self.supervisor_channel
            .take()
            .expect("worker supervisor channel ownership exists")
    }

    #[cfg(any(
        test,
        feature = "integration-test-control",
        feature = "supervisor-test-fixtures"
    ))]
    pub(crate) fn take_fixture_supervisor_transport(
        &mut self,
    ) -> Option<FixtureSupervisorTransportHandle> {
        self.fixture_supervisor_transport.take()
    }

    pub(crate) fn send_supervisor_control_request(
        &mut self,
        request: crate::WorkerControlRequest,
    ) -> Result<(), SessionError> {
        if let Some(transport) = self.fixture_supervisor_transport.as_mut() {
            return transport.send_request(request);
        }
        crate::write_control_request(
            self.supervisor_channel
                .as_mut()
                .expect("worker supervisor channel exists"),
            request,
        )
    }

    pub(crate) fn read_supervisor_control_request(
        &mut self,
    ) -> Result<crate::WorkerEnvelope<crate::WorkerControlRequest>, SessionError> {
        if let Some(transport) = self.fixture_supervisor_transport.as_mut() {
            return transport.read_request();
        }
        crate::read_control_request(
            self.supervisor_channel
                .as_mut()
                .expect("worker supervisor channel exists"),
        )
    }

    pub(crate) fn spawn(
        worker_path: &Path,
        worker_environment: &[(String, String)],
        mut request: WorkerRequest,
        fixture_supervisor_transport: bool,
    ) -> Result<Self, SessionError> {
        let direct_probe = match &request {
            WorkerRequest::PamSession(pam)
                if pam.expected_launch_mode == crate::SessionExecPlanMode::TrustedProfile =>
            {
                let binding = crate::capability_transport::worker_binding(pam)
                    .map_err(|_| SessionError::WorkerProtocolFailed)?;
                Some(DirectProbeListener::bind(binding)?)
            }
            _ => None,
        };
        if let (Some(endpoint), WorkerRequest::PamSession(pam)) = (&direct_probe, &mut request) {
            pam.probe_rendezvous = Some(crate::ProbeRendezvous {
                version: 1,
                address: endpoint.name.clone(),
                binding: endpoint.binding,
                launcher_pid: std::process::id(),
                attempt_id: pam.transaction.admission_attempt_id,
            });
        }
        // The executable stays in the launcher. No executable-capability
        // channel is installed in the worker while the direct probe transport
        // and its scope/cleanup proofs remain incomplete.
        let (mut child, supervisor_channel, fixture_transport) = spawn_worker(
            worker_path,
            worker_environment,
            fixture_supervisor_transport,
            None,
        )?;
        let stdin = child.stdin.take().ok_or(SessionError::WorkerIoFailed)?;
        let stdout = child.stdout.take().ok_or(SessionError::WorkerIoFailed)?;
        // Do not send the worker request before precommit authority and the
        // supervisor's pending lease have been durably established.
        let (reader, reader_rx, reader_cancel_tx) = spawn_reader(stdout);

        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            retained_by_supervisor: false,
            supervisor_channel: Some(supervisor_channel),
            capability_channel: None,
            direct_probe,
            capability_sent_identity: None,
            fixture_supervisor_transport: fixture_transport,
            pending_writer: Some((stdin, request)),
            writer: None,
            writer_rx: None,
            reader: Some(reader),
            reader_rx,
            reader_cancel_tx,
        })
    }

    /// Production transfer remains closed until retained cleanup and restart
    /// recovery are demonstrated across the full remote ownership chain.
    pub(crate) fn send_profile_capability(
        &mut self,
        _state: &crate::AttemptCancelState,
    ) -> Result<(), SessionError> {
        let _channel = self
            .capability_channel
            .as_ref()
            .ok_or(SessionError::WorkerProtocolFailed)?;
        Err(SessionError::WorkerRecoveryIncomplete)
    }

    /// Only the current v16 discard-before-PAM worker may use this proof. Any
    /// future worker that can pass the FD to a child must extend this proof.
    pub(crate) fn reap_capability_receiver(
        &mut self,
        identity: crate::AttemptCancelIdentity,
    ) -> Result<CapabilityReapProof, SessionError> {
        if self.capability_sent_identity != Some(identity) || self.capability_channel.is_none() {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        let _status = kill_and_reap_verified(&self.child, Instant::now() + Duration::from_secs(2))?;
        drop(self.capability_channel.take());
        self.capability_sent_identity = None;
        Ok(CapabilityReapProof { identity })
    }

    /// The supervisor retains the Child and transaction. Detach blocking
    /// reader/writer joins rather than claiming that an unconfirmed child died.
    pub(crate) fn detach_unconfirmed(&mut self) -> RetainedCapabilityWorker {
        self.retained_by_supervisor = true;
        let had_channel = self.capability_channel.take().is_some();
        drop(self.pending_writer.take());
        drop(self.writer.take());
        drop(self.reader.take());
        RetainedCapabilityWorker {
            child: Arc::clone(&self.child),
            identity: self.capability_sent_identity.take(),
            had_channel,
        }
    }

    pub(crate) fn wait_writer(&mut self, deadline: Instant) -> Result<(), SessionError> {
        if let Some((stdin, request)) = self.pending_writer.take() {
            let (writer, receiver) = spawn_writer(stdin, request);
            self.writer = Some(writer);
            self.writer_rx = Some(receiver);
        }
        let receiver = self
            .writer_rx
            .as_ref()
            .ok_or(SessionError::WorkerIoFailed)?;
        wait_thread_result(receiver, deadline, &self.child)
    }

    pub(crate) fn wait_reader(
        &mut self,
        deadline: Instant,
    ) -> Result<WorkerEnvelope<WorkerResponse>, SessionError> {
        wait_thread_result(&self.reader_rx, deadline, &self.child)
    }

    pub(crate) fn wait_child(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ExitStatus>, SessionError> {
        wait_for_exit(&self.child, deadline).map(Some)
    }

    pub(crate) fn kill_and_reap(&mut self) {
        kill_and_reap(&self.child);
    }

    pub(crate) fn finish(&mut self) {
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerAttempt {
    fn drop(&mut self) {
        if !self.retained_by_supervisor {
            self.kill_and_reap();
        }
        self.finish();
    }
}

/// Private evidence issued only after observing the exact Child reaped and
/// closing the local capability channel. It is not a payload-scope proof.
pub(crate) struct CapabilityReapProof {
    identity: crate::AttemptCancelIdentity,
}
impl CapabilityReapProof {
    pub(crate) fn matches(&self, identity: crate::AttemptCancelIdentity) -> bool {
        self.identity == identity
    }
}

/// Holds the exact worker after an indeterminate cleanup. The receiving end was
/// created solely for the v16 discard-before-PAM worker; later protocols must
/// extend this to any child that can inherit the capability.
pub(crate) struct RetainedCapabilityWorker {
    child: Arc<Mutex<Child>>,
    identity: Option<crate::AttemptCancelIdentity>,
    had_channel: bool,
}
impl RetainedCapabilityWorker {
    pub(crate) fn retry_reap(&mut self) -> Result<CapabilityReapProof, SessionError> {
        let identity = self
            .identity
            .ok_or(SessionError::WorkerRecoveryIncomplete)?;
        if !self.had_channel {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
        let _status = kill_and_reap_verified(&self.child, Instant::now() + Duration::from_secs(2))?;
        self.had_channel = false;
        Ok(CapabilityReapProof { identity })
    }
}
