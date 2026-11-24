fn runtime_with_dbus_and_locale() -> SessionChildRuntimeContext {
    let mut context = runtime();
    context.dbus_session_bus_address = Some("unix:path=/run/user/1000/bus".to_owned());
    context.imported_locale = vec![("LC_TIME".to_owned(), "C.UTF-8".to_owned())];
    let mut entries = valid_environment().entries().to_vec();
    entries.push((
        "DBUS_SESSION_BUS_ADDRESS".to_owned(),
        "unix:path=/run/user/1000/bus".to_owned(),
    ));
    entries.push(("LC_TIME".to_owned(), "C.UTF-8".to_owned()));
    context.environment =
        crate::SessionEnvironment::new(entries).expect("valid sealed test environment");
    context
}

fn sealed_expectation(runtime: SessionChildRuntimeContext) -> super::SessionChildExpectation {
    super::SessionChildExpectation {
        canonical_username: "canonical-user".to_owned(),
        session_id: "niri".to_owned(),
        target_credentials: PrivilegeDropTarget {
            uid: 1000,
            gid: 1000,
            supplementary_gids: vec![10, 20],
        },
        runtime,
        terminal: None,
    }
}

fn apply_credentials_payload(runtime: SessionChildRuntimeContext) -> Vec<u8> {
    let envelope = SessionChildEnvelope {
        version: SESSION_CHILD_PROTOCOL_VERSION,
        message: SessionChildRequest::ApplyCredentials {
            canonical_username: "canonical-user".to_owned(),
            session_id: "niri".to_owned(),
            credentials: SessionChildUnixCredentials {
                uid: 1000,
                gid: 1000,
                supplementary_gids: vec![10, 20],
            },
            runtime,
            terminal: None,
        },
    };
    let mut payload = serde_json::to_vec(&envelope).expect("request should serialize");
    payload.push(b'\n');
    payload
}

#[test]
fn child_core_ready_observation_is_independent_of_external_environment() {
    let custom_runtime = runtime_with_dbus_and_locale();
    let expectation = sealed_expectation(custom_runtime.clone());
    let payload = apply_credentials_payload(custom_runtime.clone());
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
    let code =
        super::run_child_process_with_dropper(Cursor::new(payload), &mut output, &dropper, 42);
    assert_eq!(code, 0);
    let response: SessionChildEnvelope<SessionChildResponse> =
        serde_json::from_slice(&output[..output.len() - 1]).expect("response should parse");
    let report = super::validate_ready_response(response.message, &expectation, 42, false)
        .expect("ready response must reflect sealed applied environment only");
    assert_eq!(
        report
            .runtime_environment
            .dbus_session_bus_address
            .as_deref(),
        Some("unix:path=/run/user/1000/bus")
    );
    assert_eq!(
        report.runtime_environment.imported_locale,
        vec![("LC_TIME".to_owned(), "C.UTF-8".to_owned())]
    );
    assert!(report
        .runtime_environment
        .forbidden_variables_present
        .is_empty());

    let mut missing_vtnr = custom_runtime.environment.entries().to_vec();
    missing_vtnr.retain(|(key, _)| key != "XDG_VTNR");
    assert!(super::observed_runtime_environment_from_vars(&custom_runtime, &missing_vtnr).is_err());

    let mut mismatched_desktop = custom_runtime.environment.entries().to_vec();
    for (key, value) in &mut mismatched_desktop {
        if key == "XDG_CURRENT_DESKTOP" {
            *value = "other-desktop".to_owned();
        }
    }
    assert!(
        super::observed_runtime_environment_from_vars(&custom_runtime, &mismatched_desktop)
            .is_err()
    );
}
