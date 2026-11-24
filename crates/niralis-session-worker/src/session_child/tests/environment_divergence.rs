fn ready_from_observed_env(
    observed: SessionRuntimeEnvironmentProof,
) -> SessionChildResponse {
    SessionChildResponse::Ready {
        canonical_username: "canonical-user".to_owned(),
        session_id: "niri".to_owned(),
        child_pid: 42,
        applied_credentials: SessionChildUnixCredentials {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        },
        credential_proof: super::protocol::SessionChildCredentialProof {
            real_uid: 1000,
            effective_uid: 1000,
            saved_uid: 1000,
            real_gid: 1000,
            effective_gid: 1000,
            saved_gid: 1000,
            supplementary_gids: vec![10, 20],
        },
        isolation_proof: Box::new(proof()),
        process_identity: SessionProcessIdentityProof {
            pid: 42,
            sid: 42,
            pgid: 42,
        },
        runtime_environment: Box::new(observed),
        exec_probe_version: SESSION_EXEC_PROBE_VERSION,
        terminal_proof: Box::new(None),
    }
}

#[test]
fn ready_validation_rejects_divergences_between_expected_and_applied_environment() {
    let custom_runtime = runtime_with_dbus_and_locale();
    let expectation = sealed_expectation(custom_runtime.clone());
    let mut base_vars = custom_runtime.environment.entries().to_vec();

    let valid_observed =
        super::observed_runtime_environment_from_vars(&custom_runtime, &base_vars)
            .expect("exact applied environment should observe cleanly");
    assert!(
        super::validate_ready_response(ready_from_observed_env(valid_observed), &expectation, 42, false)
            .is_ok()
    );

    let single_var_mutations = [
        ("HOME", "/home/divergent"),
        ("USER", "other-user"),
        ("LOGNAME", "other-user"),
        ("SHELL", "/bin/sh"),
        ("PATH", "/tmp/untrusted:/usr/bin"),
        ("XDG_RUNTIME_DIR", "/run/user/2000"),
        ("XDG_SESSION_TYPE", "x11"),
        ("XDG_SESSION_CLASS", "greeter"),
        ("XDG_SESSION_ID", "other-session"),
        ("XDG_SEAT", "seat1"),
        ("XDG_VTNR", "2"),
        ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/2000/bus"),
        ("LC_TIME", "pt_BR.UTF-8"),
    ];

    let check_rejected = |label: &str, vars: &[(String, String)]| {
        let observed = super::observed_runtime_environment_from_vars(&custom_runtime, vars)
            .unwrap_or_else(|()| panic!("observer should inspect mutated vars for {label}"));
        assert_eq!(
            super::validate_ready_response(ready_from_observed_env(observed), &expectation, 42, false),
            Err(super::SessionChildError::ProtocolFailed),
            "environment divergence `{label}` must be rejected"
        );
    };

    for (target_key, new_value) in single_var_mutations {
        let mut mutated = base_vars.clone();
        for (key, value) in &mut mutated {
            if key == target_key {
                *value = new_value.to_owned();
            }
        }
        check_rejected(target_key, &mutated);
    }

    let mut desktop_mutated = base_vars.clone();
    for (key, value) in &mut desktop_mutated {
        if matches!(
            key.as_str(),
            "XDG_SESSION_DESKTOP" | "XDG_CURRENT_DESKTOP" | "DESKTOP_SESSION"
        ) {
            *value = "sway".to_owned();
        }
    }
    check_rejected("XDG_SESSION_DESKTOP", &desktop_mutated);

    base_vars.push(("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned()));
    check_rejected("LD_PRELOAD", &base_vars);

    let mut unexpected_var = custom_runtime.environment.entries().to_vec();
    unexpected_var.push(("NIRALIS_EXTERNAL_LEAK".to_owned(), "1".to_owned()));
    check_rejected("NIRALIS_EXTERNAL_LEAK", &unexpected_var);

    let mut applied_runtime = custom_runtime.clone();
    let mut diverged_entries = custom_runtime.environment.entries().to_vec();
    for (key, value) in &mut diverged_entries {
        if key == "XDG_VTNR" {
            *value = "7".to_owned();
        }
    }
    applied_runtime.environment =
        crate::SessionEnvironment::new(diverged_entries).expect("valid sealed test environment");
    let dropper = StubDropper {
        result: Ok(AppliedCredentials {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        }),
        calls: AtomicUsize::new(0),
        target: Mutex::new(None),
    };
    let mut output = Vec::new();
    let code = super::run_child_process_with_dropper(
        Cursor::new(apply_credentials_payload(applied_runtime)),
        &mut output,
        &dropper,
        42,
    );
    assert_eq!(code, 0);
    let response: SessionChildEnvelope<SessionChildResponse> =
        serde_json::from_slice(&output[..output.len() - 1]).expect("response should parse");
    assert_eq!(
        super::validate_ready_response(response.message, &expectation, 42, false),
        Err(super::SessionChildError::ProtocolFailed),
        "applied child environment diverging from expectation must be rejected"
    );
}
