use super::super::*;

pub(crate) fn verify_probe_preconditions_for_transfer(
    session_pid: u32,
    expected_uid: u32,
    allow_fixture_direct_probe: bool,
    revalidate: impl FnOnce() -> Result<(), SessionError>,
) -> Result<(), SessionError> {
    let policy_generation = if allow_fixture_direct_probe {
        None
    } else {
        Some(verify_effective_selinux_probe_preconditions(session_pid)?)
    };
    let pinned_probe = LiveProbePidfd::open(session_pid)?;
    revalidate()?;
    pinned_probe.require_live()?;
    if let Some(expected_generation) = policy_generation {
        if verify_effective_selinux_probe_preconditions(session_pid)? != expected_generation {
            return Err(SessionError::WorkerRecoveryIncomplete);
        }
    }
    let (probe_uid, probe_gid) = crate::launcher::recovery::read_process_credentials(session_pid)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    if probe_uid != expected_uid {
        return Err(SessionError::WorkerRecoveryIncomplete);
    }
    crate::launcher::recovery::verify_probe_status(session_pid, probe_uid, probe_gid)
        .map_err(|_| SessionError::WorkerRecoveryIncomplete)?;
    pinned_probe.require_live()
}

impl WorkerAttempt {
    /// This is intentionally fail-closed until the transfer and global
    /// disposal proof are connected to durable recovery.
    pub(crate) fn gate_direct_probe_after_scope(
        &mut self,
        session_pid: u32,
        expected_uid: u32,
        deadline: Instant,
        cancel: &crate::AttemptCancelState,
        allow_fixture_direct_probe: bool,
        revalidate: impl FnOnce() -> Result<(), SessionError>,
    ) -> Result<(), SessionError> {
        let Some(endpoint) = self.direct_probe.as_mut() else { return Ok(()); };
        let _address = &endpoint.name;
        let peer = endpoint.wait_exact(session_pid, expected_uid, deadline, cancel)?;
        verify_direct_peer(&peer, session_pid, expected_uid)?;
        verify_probe_preconditions_for_transfer(
            session_pid,
            expected_uid,
            allow_fixture_direct_probe,
            revalidate,
        )?;
        gate_direct_probe_transfer(peer, cancel, &endpoint.binding, session_pid, deadline, allow_fixture_direct_probe)
    }
}
