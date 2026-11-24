use super::*;

impl PersistentRecoveryRecord {
    pub(crate) fn durable_vt_context(&self) -> Option<&DurableVtContext> {
        match &self.console_identity {
            DurableConsoleIdentity::VtBacked(context)
                if matches!(self.format_version, 3 | RECOVERY_FORMAT_VERSION)
                    && context.schema_version == 1 =>
            {
                Some(context)
            }
            DurableConsoleIdentity::NonVt(_)
            | DurableConsoleIdentity::LegacyInsufficientConsoleIdentity
            | DurableConsoleIdentity::VtBacked(_) => None,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepared(
        id: &str,
        worker_pid: u32,
        launcher_pid: u32,
        user: &str,
        session: &str,
        seat_generation: u64,
        previous: &CapturedPreviousVt,
        payload: &SupervisorPreparedPayload,
    ) -> Result<Self, ()> {
        let boot = current_boot_id().unwrap_or_else(|_| "unavailable".to_owned());
        let identity = payload.boundary.identity();
        let console_identity =
            durable_console_identity(payload, previous, seat_generation).ok_or(())?;
        Ok(Self {
            format_version: RECOVERY_FORMAT_VERSION,
            lifecycle_id: id.to_owned(),
            sequence: 1,
            created_at_unix: current_unix_time(),
            created_boot_id: boot.clone(),
            last_updated_boot_id: boot,
            state: "payload_prepared".to_owned(),
            uid: identity.expected_uid,
            gid: payload.target_gid,
            username: user.to_owned(),
            session_name: session.to_owned(),
            seat: payload.vt.seat.clone(),
            seat_generation,
            worker_pid,
            launcher_pid,
            launcher_starttime: proc_starttime(launcher_pid),
            launcher_executable: proc_executable(launcher_pid),
            worker_starttime: proc_starttime(worker_pid),
            worker_executable: proc_executable(worker_pid),
            worker_cgroup: proc_cgroup(worker_pid),
            leader_pid: Some(payload.boundary.leader_pid()),
            leader_starttime: proc_starttime(payload.boundary.leader_pid()),
            leader_executable: proc_executable(payload.boundary.leader_pid()),
            payload_unit: Some(identity.unit_name.clone()),
            transient: Some(true),
            invocation_id: Some(identity.invocation_id.clone()),
            object_path: payload.boundary.object_path().map(str::to_owned),
            control_group: payload.boundary.control_group().map(str::to_owned),
            slice: payload.boundary.slice().map(str::to_owned),
            logind_session_id: Some(identity.logind_session_id.as_str().to_owned()),
            logind_object_path: Some(payload.logind.object_path.clone()),
            console_identity,
            target_vt: None,
            previous_vt: None,
            pam_status: "opened_by_worker".to_owned(),
            operation_ledger: DurableOperationLedger::default(),
            quarantine_reason: None,
            vt_cleanup_snapshot: None,
            vt_busy_provenance: None,
            vt_recovery_attempts: Vec::new(),
        })
    }
    pub(crate) fn transition(&mut self, state: &str) -> Result<(), &'static str> {
        if state.is_empty() || state.len() > 64 || state.as_bytes().contains(&0) {
            return Err("invalid durable state");
        }
        self.sequence = self.sequence.checked_add(1).ok_or("sequence overflow")?;
        self.state = state.to_owned();
        self.last_updated_boot_id = current_boot_id().map_err(|_| "boot id unavailable")?;
        Ok(())
    }
}
