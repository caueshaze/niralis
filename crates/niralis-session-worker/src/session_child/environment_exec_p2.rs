fn exec_probe(
    runtime: &SessionChildRuntimeContext,
    username: &str,
    session_id: &str,
    terminal: Option<&SessionChildTerminalContext>,
) -> Result<(), ()> {
    let probe = runtime.probe_path.to_path_buf().map_err(|_| ())?;
    if !probe.is_absolute() {
        return Err(());
    }
    let handoff = SessionProbeHandoff {
        version: SESSION_EXEC_PROBE_VERSION,
        probe_rendezvous: runtime.probe_rendezvous.clone(),
        expected_verity: runtime.expected_verity,
        capability_binding: runtime.probe_rendezvous.as_ref().map(|r| r.binding),
        capability_launcher_pid: runtime.probe_rendezvous.as_ref().map(|r| r.launcher_pid),
        capability_address: runtime.probe_rendezvous.as_ref().map(|r| r.address.clone()),
        exec_plan: runtime.exec_plan.clone(),
        environment: runtime.environment.clone(),
        selinux_exec_context: runtime.selinux_exec_context.clone(),
    };
    let payload = serde_json::to_vec(&handoff).map_err(|_| ())?;
    if payload.is_empty() || payload.len() > protocol::MAX_SESSION_CHILD_MESSAGE_BYTES {
        return Err(());
    }
    let name = std::ffi::CString::new("niralis-probe-handoff").map_err(|_| ())?;
    let handoff_fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC) };
    if handoff_fd < 0 {
        return Err(());
    }
    let result = (|| {
        let mut file = unsafe { std::fs::File::from_raw_fd(handoff_fd) };
        file.write_all(&payload).map_err(|_| ())?;
        file.sync_all().map_err(|_| ())?;
        if file.rewind().is_err() {
            return Err(());
        }
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(());
        }
        let source = file.into_raw_fd();
        if unsafe { libc::dup2(source, PROBE_HANDOFF_FD) } < 0 {
            unsafe { libc::close(source) };
            return Err(());
        }
        if source != PROBE_HANDOFF_FD {
            unsafe { libc::close(source) };
        }
        if unsafe { libc::fcntl(PROBE_HANDOFF_FD, libc::F_SETFD, 0) } < 0 {
            return Err(());
        }
        Ok(())
    })();
    result?;

    let mut command = Command::new(probe);
    command.arg(username).arg(session_id);
    if let Some(terminal) = terminal {
        command
            .arg("--terminal-seat")
            .arg(&terminal.seat)
            .arg("--terminal-vtnr")
            .arg(terminal.vtnr.to_string())
            .arg("--terminal-major")
            .arg(terminal.device_major.to_string())
            .arg("--terminal-minor")
            .arg(terminal.device_minor.to_string());
    }
    select_probe_context_for_profile(
        runtime.exec_plan.is_trusted_profile(), runtime.selinux_exec_context.is_some(),
        || crate::selinux::prepare_profile_probe_bootstrap().map_err(|_| ()),
    )?;
    let _ = std::os::unix::process::CommandExt::exec(&mut command);
    Err(())
}

#[cfg(test)]
mod profile_probe_context_tests {
    use super::select_probe_context_for_profile;
    use std::cell::Cell;
    #[test]
    fn traditional_never_selects_probe_context_and_profile_requires_pam() {
        let calls = Cell::new(0);
        assert!(select_probe_context_for_profile(false, false, || { calls.set(calls.get()+1); Err(()) }).is_ok());
        assert_eq!(calls.get(), 0);
        assert!(select_probe_context_for_profile(true, false, || { calls.set(calls.get()+1); Ok(()) }).is_err());
        assert_eq!(calls.get(), 0);
        assert!(select_probe_context_for_profile(true, true, || { calls.set(calls.get()+1); Err(()) }).is_err());
        assert_eq!(calls.get(), 1);
        let pam = crate::selinux::PamSelinuxExecContext::new("user_u:user_r:user_t:s0:c1,c2".to_string()).unwrap();
        assert!(select_probe_context_for_profile(true, true, || Ok(())).is_ok());
        assert_eq!(pam.as_str(), "user_u:user_r:user_t:s0:c1,c2");
    }
}
