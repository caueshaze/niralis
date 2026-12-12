impl WorkerSupervisor {
    fn observe_seat(&self, seat: &str) -> crate::SeatObservation {
        let (result, receiver) = mpsc::channel();
        if self.sender.send(WorkerSupervisorMessage::ObserveSeat { seat: seat.to_owned(), result }).is_err() { return crate::SeatObservation::backend_unavailable(); }
        receiver.recv_timeout(Duration::from_secs(1)).unwrap_or_else(|_| crate::SeatObservation::backend_unavailable())
    }

    fn startup_capture_state(&self) -> Result<niralis_discovery::ProfileCaptureStartupState, SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender.send(WorkerSupervisorMessage::StartupCaptureState { result }).map_err(|_| SessionError::WorkerIoFailed)?;
        receiver.recv_timeout(Duration::from_secs(1)).map_err(|_| SessionError::WorkerIoFailed)
    }

    fn seat_generation(&self, seat: &str) -> Option<u64> {
        let (result, receiver) = mpsc::channel();
        self.sender.send(WorkerSupervisorMessage::SeatGeneration { seat: seat.to_owned(), result }).ok()?;
        receiver.recv_timeout(Duration::from_secs(1)).ok().flatten()
    }
    fn recovery_admin(
        &self,
        request: crate::RecoveryAdminRequest,
    ) -> Result<crate::RecoveryAdminResponse, SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::RecoveryAdmin { request, result })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }
    fn cancel_admission(&self, lease: supervisor_loop::admission::AdmissionRollbackLease) {
        let _ = self
            .sender
            .send(WorkerSupervisorMessage::CancelAdmission { lease });
    }
    fn record_prepared_scope(
        &self,
        seat: &str,
        worker_id: &str,
        worker_pid: u32,
        session_pid: u32,
        identity: crate::PayloadScopeIdentity,
        registration_nonce: String,
    ) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::RecordPreparedScope {
                seat: seat.to_owned(),
                worker_id: worker_id.to_owned(),
                worker_pid,
                session_pid,
                identity,
                registration_nonce,
                result,
            })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }

    fn revalidate_prepared_scope(
        &self, seat: &str, worker_id: &str, process: (u32, u32, u64),
        identity: crate::PayloadScopeIdentity, registration_nonce: String,
    ) -> Result<(), SessionError> {
        let (worker_pid, session_pid, attempt_id) = process;
        let (result, receiver) = mpsc::channel();
        self.sender.send(WorkerSupervisorMessage::RevalidatePreparedScope {
            seat: seat.to_owned(), worker_id: worker_id.to_owned(), worker_pid, session_pid, attempt_id,
            identity, registration_nonce, result,
        }).map_err(|_| SessionError::WorkerIoFailed)?;
        receiver.recv_timeout(Duration::from_secs(1)).map_err(|_| SessionError::WorkerIoFailed)?
    }

    fn mark_payload_registered(
        &self,
        seat: &str,
        worker_id: &str,
        worker_pid: u32,
    ) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::MarkPayloadRegistered {
                seat: seat.to_owned(),
                worker_id: worker_id.to_owned(),
                worker_pid,
                result,
            })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }

    fn begin_release(&self, request: ReleaseRequest) -> Result<ReleaseToken, SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::BeginRelease { request, result })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }

    fn complete_release(
        &self,
        token: ReleaseToken,
        verification: crate::ScopeReleaseVerification,
    ) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::CompleteRelease {
                token,
                verification,
                result,
            })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }

    fn terminate(&self, session: StartedSession) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::Terminate {
                session,
                runtime_id: None,
                result,
            })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }

    #[cfg(any(test, feature = "integration-test-control"))]
    fn terminate_runtime(&self, runtime_id: RuntimeSessionId) -> Result<(), SessionError> {
        let (result, receiver) = mpsc::channel();
        self.sender
            .send(WorkerSupervisorMessage::Terminate {
                session: StartedSession {
                    username: String::new(),
                    session: niralis_protocol::SessionInfo {
                        id: String::new(),
                        name: String::new(),
                        kind: niralis_protocol::SessionKind::Wayland,
                    },
                },
                runtime_id: Some(runtime_id),
                result,
            })
            .map_err(|_| SessionError::WorkerIoFailed)?;
        receiver
            .recv_timeout(Duration::from_secs(1))
            .map_err(|_| SessionError::WorkerIoFailed)?
    }
}

#[cfg(test)]
#[path = "observation_api_tests.rs"]
mod observation_api_tests;
