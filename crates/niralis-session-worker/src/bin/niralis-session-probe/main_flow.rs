fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 && args.len() != 11 {
        std::process::exit(1);
    }
    let username = args[1].clone();
    let session_id = args[2].clone();
    let handoff = match read_handoff() {
        Ok(handoff) => handoff,
        Err(()) => std::process::exit(1),
    };
    // Enter the reduced-inspection state as early as the validated handoff
    // identifies profile mode, before Ready and before any capability.
    #[cfg(feature = "worker-test-fixtures")]
    let skip_selinux_probe_context =
        std::env::var_os("NIRALIS_I1C_FIXTURE_ALLOW_PROBE_CAPABILITY").is_some_and(|v| v == "1");
    #[cfg(not(feature = "worker-test-fixtures"))]
    let skip_selinux_probe_context = false;
    if handoff.exec_plan.is_trusted_profile()
        && !skip_selinux_probe_context
        && restrict_profile_dumpability().is_err()
    {
        std::process::exit(1);
    }
    let (terminal_requested, terminal_proof) = terminal_proof_for_args(&args);
    let audit = match LinuxPostDropAuditor.audit() {
        Ok(value) => value,
        Err(_) => std::process::exit(1),
    };
    let mut groups = vec![0 as libc::gid_t; 65536];
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    if count < 0 {
        std::process::exit(1);
    }
    groups.truncate(count as usize);
    groups.sort_unstable();
    groups.dedup();
    let gid = unsafe { libc::getgid() as u32 };
    groups.retain(|group| *group != gid);
    let groups: Vec<u32> = groups;
    let (mut ruid, mut euid, mut suid) = (0, 0, 0);
    let (mut rgid, mut egid, mut sgid) = (0, 0, 0);
    if unsafe { libc::getresuid(&mut ruid, &mut euid, &mut suid) } != 0
        || unsafe { libc::getresgid(&mut rgid, &mut egid, &mut sgid) } != 0
    {
        std::process::exit(1);
    }
    let path = |name: &str| {
        std::env::var_os(name)
            .and_then(|p| SessionChildUnixPath::new(std::path::Path::new(&p)).ok())
    };
    let home = match path("HOME") {
        Some(v) => v,
        None => std::process::exit(1),
    };
    let shell = match path("SHELL") {
        Some(v) => v,
        None => std::process::exit(1),
    };
    let cwd = match std::env::current_dir()
        .ok()
        .and_then(|p| SessionChildUnixPath::new(&p).ok())
    {
        Some(v) => v,
        None => std::process::exit(1),
    };
    let (imported_locale, forbidden_variables_present) = validated_locale();
    if !skip_selinux_probe_context && niralis_session_worker::prove_user_bus().is_err() {
        std::process::exit(1);
    }
    if handoff.exec_plan.is_trusted_profile() && !skip_selinux_probe_context
        && (close_unexpected_profile_fds().is_err()
            || niralis_session_worker::enter_profile_possession_domain().is_err()) {
        std::process::exit(1);
    }
    let pid = std::process::id();
    let sid = unsafe { libc::getsid(0) as u32 };
    let pgid = unsafe { libc::getpgid(0) as u32 };
    if sid != pid || pgid != pid {
        std::process::exit(1);
    }
    let response = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildResponse::Ready {
            canonical_username: username.clone(),
            session_id,
            child_pid: pid,
            applied_credentials: SessionChildUnixCredentials {
                uid: ruid,
                gid: rgid,
                supplementary_gids: groups.clone(),
            },
            credential_proof: SessionChildCredentialProof {
                real_uid: ruid,
                effective_uid: euid,
                saved_uid: suid,
                real_gid: rgid,
                effective_gid: egid,
                saved_gid: sgid,
                supplementary_gids: groups,
            },
            isolation_proof: Box::new(SessionChildIsolationProof::from(&audit)),
            process_identity: SessionProcessIdentityProof { pid, sid, pgid },
            runtime_environment: Box::new(SessionRuntimeEnvironmentProof {
                home,
                user: match std::env::var("USER") {
                    Ok(value) => value,
                    Err(_) => std::process::exit(1),
                },
                logname: match std::env::var("LOGNAME") {
                    Ok(value) => value,
                    Err(_) => std::process::exit(1),
                },
                shell,
                path: std::env::var("PATH").unwrap_or_default(),
                session_type: std::env::var("XDG_SESSION_TYPE").unwrap_or_default(),
                session_class: std::env::var("XDG_SESSION_CLASS").unwrap_or_default(),
                session_desktop: std::env::var("XDG_SESSION_DESKTOP").unwrap_or_default(),
                session_id: std::env::var("XDG_SESSION_ID").unwrap_or_default(),
                runtime_dir: path("XDG_RUNTIME_DIR").unwrap_or_else(|| std::process::exit(1)),
                seat: std::env::var("XDG_SEAT").unwrap_or_default(),
                vtnr: std::env::var("XDG_VTNR")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                dbus_session_bus_address: std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
                imported_locale,
                forbidden_variables_present,
                user_bus_connected: true,
                cwd,
                exec_plan: handoff.exec_plan.clone(),
            }),
            exec_probe_version: SESSION_EXEC_PROBE_VERSION,
            terminal_proof: Box::new(terminal_proof),
        },
    };
    let mut out = std::io::stdout().lock();
    if serde_json::to_writer(&mut out, &response).is_err() || out.write_all(b"\n").is_err() {
        std::process::exit(1);
    }
    if out.flush().is_err() {
        std::process::exit(1);
    }
    drop(out);

    // The terminal has been proved and is no longer needed as an inherited
    // descriptor. Keep the controlling terminal association, but ensure the
    // final compositor cannot inherit FD 3.
    if terminal_requested
        && (!handoff.exec_plan.is_trusted_profile() || skip_selinux_probe_context)
        && unsafe { libc::close(3) } < 0 {
        std::process::exit(1);
    }

    // Ready above proves only the initial post-drop state. For a profile the
    // second phase must complete before this probe reads CommitExec.
    // Preparation is separate from CommitExec and is consumed even when the
    // later capability requirements fail closed. Traditional sessions never
    // receive this message.
    // Resolve the optional SELinux entry point before any executable FD can
    // arrive. The pending context itself is still applied only after Exec.
    let prepared_selinux = if handoff.exec_plan.is_trusted_profile()
        && handoff.selinux_exec_context.is_some()
    {
        match PreparedSelinuxExec::prepare() {
            Ok(prepared) => Some(prepared),
            Err(_) => {
                write_final_exec_failure("selinux_prepare");
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    if handoff.exec_plan.is_trusted_profile()
        && (close_unexpected_profile_fds().is_err() || !read_prepare_capability())
    {
        std::process::exit(1);
    }
    let requirements = verified_exec::capability_requirements(
        handoff.exec_plan.is_trusted_profile(),
        handoff.expected_verity,
        handoff.capability_binding,
        handoff.capability_launcher_pid,
    )
    .unwrap_or_else(|_| std::process::exit(1));
    let verified_capability = match requirements {
        None if handoff.capability_address.is_none() => None,
        None => std::process::exit(1),
        Some((measure, binding, launcher_pid)) => {
            // Only the probe creates this endpoint, after an explicit prepare
            // message. The worker never owns the connected socket.
            let name = handoff
                .capability_address
                .as_deref()
                .unwrap_or_else(|| std::process::exit(1));
            if !name.starts_with("niralis-i1c-")
                || name.len() != "niralis-i1c-".len() + 64
                || !name["niralis-i1c-".len()..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            {
                std::process::exit(1);
            }
            use std::os::linux::net::SocketAddrExt;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .unwrap_or_else(|_| std::process::exit(1));
            let socket = std::os::unix::net::UnixStream::connect_addr(&address)
                .unwrap_or_else(|_| std::process::exit(1));
            match verified_exec::receive_verified_capability(socket, launcher_pid, binding, measure) {
                Ok(verified) => Some(verified),
                Err(_) => std::process::exit(1),
            }
        }
    };

    if !read_commit() {
        std::process::exit(1);
    }
    if unsafe { libc::fcntl(4, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        write_final_exec_failure("status_pipe_cloexec");
        std::process::exit(1);
    }
    if let Some(context) = handoff.selinux_exec_context.as_ref() {
        let result = if handoff.exec_plan.is_trusted_profile() {
            prepared_selinux.as_ref().ok_or(()).and_then(|prepared| prepared.apply_pending(context).map_err(|_| ()))
        } else {
            LinuxSelinuxContextManager.apply_pending(context).map_err(|_| ())
        };
        if result.is_err() {
            write_final_exec_failure("selinux_setexeccon");
            std::process::exit(1);
        }
    }
    if let Err(stage) = exec_final(
        &handoff.exec_plan,
        &handoff.environment,
        handoff.expected_verity,
        verified_capability,
    ) {
        write_final_exec_failure(stage);
        std::process::exit(1);
    }
    std::process::exit(1);
}

include!("main_flow_helpers.rs");
