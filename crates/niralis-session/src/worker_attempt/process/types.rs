use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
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
    direct_probe: Option<DirectProbeListener>,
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

#[path = "worker_attempt_impl.rs"]
mod worker_attempt_impl;

pub(crate) use worker_attempt_impl::probe_gate::verify_probe_preconditions_for_transfer;
pub(crate) use worker_attempt_impl::retained::RetainedCapabilityWorker;
