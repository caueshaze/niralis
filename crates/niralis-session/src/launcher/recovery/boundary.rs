use super::*;

pub(crate) trait LivePayloadBoundary: Send + fmt::Debug {
    fn identity(&self) -> &crate::PayloadScopeIdentity;
    fn object_path(&self) -> Option<&str> {
        None
    }
    fn control_group(&self) -> Option<&str> {
        None
    }
    fn slice(&self) -> Option<&str> {
        None
    }
    fn leader_pid(&self) -> u32;
    /// Revalidate the pinned lifecycle and live leader. Fixtures default to refusal.
    fn verify_direct_peer_lifecycle(
        &self,
        _pid: u32,
        _expected_gid: u32,
        _expected_executable: (u64, u64),
    ) -> Result<(), SupervisorRecoveryError> {
        Err(SupervisorRecoveryError::InvalidPayloadIdentity)
    }
    fn recover_live_emergency(
        &mut self,
        worker_exit: ExitStatus,
        timeout: Duration,
    ) -> Result<SupervisorEmergencyBoundaryProof, SupervisorRecoveryError>;
    fn verify_empty(
        &mut self,
        worker_exit: ExitStatus,
    ) -> Result<SupervisorEmergencyBoundaryProof, SupervisorRecoveryError>;
    fn release_live(&mut self) -> Result<(), SupervisorRecoveryError>;
}
#[derive(Debug)]
pub(crate) struct LinuxLivePayloadBoundary {
    pub(crate) pin: LivePinnedInvocationUnit,
    pub(crate) leader: SupervisorLeaderPidfd,
}

impl LivePayloadBoundary for LinuxLivePayloadBoundary {
    fn identity(&self) -> &crate::PayloadScopeIdentity {
        self.pin.identity()
    }

    fn leader_pid(&self) -> u32 {
        self.leader.pid
    }

    fn verify_direct_peer_lifecycle(
        &self,
        pid: u32,
        expected_gid: u32,
        expected_executable: (u64, u64),
    ) -> Result<(), SupervisorRecoveryError> {
        let pidfd_is_live = || {
            let mut pollfd = libc::pollfd {
                fd: self.leader.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // Any readiness, hangup, invalid descriptor or poll failure is not
            // a live-identity proof.
            unsafe { libc::poll(&mut pollfd, 1, 0) == 0 && pollfd.revents == 0 }
        };
        if pid == 0 || pid != self.leader.pid || !pidfd_is_live() {
            return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
        }
        self.pin.revalidate(false)?;
        if read_pid_cgroup(pid)? != self.pin.control_group() {
            return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
        }
        verify_probe_status(pid, self.pin.identity().expected_uid, expected_gid)?;
        verify_probe_executable_metadata(pid, expected_executable)?;
        if !pidfd_is_live() {
            return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
        }
        self.pin.revalidate(false)?;
        verify_probe_status(pid, self.pin.identity().expected_uid, expected_gid)?;
        verify_probe_executable_metadata(pid, expected_executable)?;
        if !pidfd_is_live() {
            return Err(SupervisorRecoveryError::InvalidPayloadIdentity);
        }
        Ok(())
    }

    fn object_path(&self) -> Option<&str> {
        Some(self.pin.object_path())
    }
    fn control_group(&self) -> Option<&str> {
        Some(self.pin.control_group())
    }
    fn slice(&self) -> Option<&str> {
        Some(self.pin.slice())
    }

    fn recover_live_emergency(
        &mut self,
        worker_exit: ExitStatus,
        timeout: Duration,
    ) -> Result<SupervisorEmergencyBoundaryProof, SupervisorRecoveryError> {
        self.pin.revalidate(true)?;
        let initial_state = self.pin.boundary_state()?;
        let mut observer = match initial_state {
            SupervisorBoundaryState::Populated => {
                Some(CgroupEventsObserver::open(self.pin.control_group())?)
            }
            SupervisorBoundaryState::Empty | SupervisorBoundaryState::Absent => None,
        };
        if matches!(initial_state, SupervisorBoundaryState::Populated) {
            self.pin.request_live_emergency_kill()?;
        }
        wait_for_emergency_boundary(&self.leader, observer.as_mut(), &self.pin, timeout)?;
        prove_linux_supervisor_emergency_boundary(self, worker_exit)
    }

    fn verify_empty(
        &mut self,
        worker_exit: ExitStatus,
    ) -> Result<SupervisorEmergencyBoundaryProof, SupervisorRecoveryError> {
        prove_linux_supervisor_emergency_boundary(self, worker_exit)
    }

    fn release_live(&mut self) -> Result<(), SupervisorRecoveryError> {
        self.pin.release_live()
    }
}

pub(crate) struct SupervisorPreparedPayload {
    pub(crate) boundary: Box<dyn LivePayloadBoundary>,
    pub(crate) logind: SupervisorLogindSessionIdentity,
    pub(crate) vt: SupervisorVtIdentity,
    pub(crate) target_gid: u32,
}

impl fmt::Debug for SupervisorPreparedPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupervisorPreparedPayload")
            .field("boundary", &self.boundary)
            .field("logind", &self.logind)
            .field("vt", &self.vt)
            .field("target_gid", &self.target_gid)
            .finish()
    }
}
