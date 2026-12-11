use super::*;

impl WorkerAttempt {
    #[cfg(test)]
    pub(crate) fn fixture_sent_capability(child: Arc<Mutex<Child>>) -> Self {
        let (reader_cancel_tx, reader_rx) = mpsc::channel();
        Self {
            child,
            retained_by_supervisor: false,
            supervisor_channel: None,
            direct_probe: None,
            fixture_supervisor_transport: None,
            pending_writer: None,
            writer: None,
            writer_rx: None,
            reader: None,
            reader_rx,
            reader_cancel_tx,
        }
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
                if pam.expected_launch_mode == crate::SessionExecPlanMode::TrustedProfile
                    && pam.probe_rendezvous.is_none() =>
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
        // channel is installed in the worker; direct-to-probe transfer remains
        // fail-closed until deployment/disposal proofs are complete.
        let (mut child, supervisor_channel, fixture_transport) =
            spawn_worker(worker_path, worker_environment, fixture_supervisor_transport)?;
        let stdin = child.stdin.take().ok_or(SessionError::WorkerIoFailed)?;
        let stdout = child.stdout.take().ok_or(SessionError::WorkerIoFailed)?;
        // Do not send the worker request before precommit authority and the
        // supervisor's pending lease have been durably established.
        let (reader, reader_rx, reader_cancel_tx) = spawn_reader(stdout);

        Ok(Self {
            child: Arc::new(Mutex::new(child)),
            retained_by_supervisor: false,
            supervisor_channel: Some(supervisor_channel),
            direct_probe,
            fixture_supervisor_transport: fixture_transport,
            pending_writer: Some((stdin, request)),
            writer: None,
            writer_rx: None,
            reader: Some(reader),
            reader_rx,
            reader_cancel_tx,
        })
    }

    /// The supervisor retains the Child and transaction. Detach blocking
    /// reader/writer joins rather than claiming that an unconfirmed probe died.
    pub(crate) fn detach_unconfirmed(&mut self) -> retained::RetainedCapabilityWorker {
        self.retained_by_supervisor = true;
        drop(self.pending_writer.take());
        drop(self.writer.take());
        drop(self.reader.take());
        retained::RetainedCapabilityWorker {
            _child: Arc::clone(&self.child),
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

#[path = "worker_attempt_retained.rs"]
pub(super) mod retained;
#[path = "worker_attempt_probe_gate.rs"]
pub(super) mod probe_gate;
