#[test]
fn pam_worker_rejects_an_inherited_logind_session_before_pam_or_vt() {
    struct ExistingSessionLogind;

    impl crate::LogindSessionResolver for ExistingSessionLogind {
        fn resolve_by_pid(
            &self,
            _pid: u32,
        ) -> Result<Option<crate::LogindSessionIdentity>, crate::LogindError> {
            Ok(Some(crate::LogindSessionIdentity {
                id: crate::LogindSessionId::new("ssh-session".to_owned()).unwrap(),
                uid: 1000,
                session_type: "tty".to_owned(),
                class: "user".to_owned(),
                desktop: None,
                seat: None,
                vtnr: None,
            }))
        }

        fn resolve_by_id(
            &self,
            _id: &crate::LogindSessionId,
        ) -> Result<Option<crate::LogindSessionIdentity>, crate::LogindError> {
            unreachable!("pre-PAM rejection must not query a session by id")
        }
    }

    let mut reader = Cursor::new(format!(
        "{}\n",
        serde_json::to_string(&request()).expect("json")
    ));
    let mut writer = Vec::new();
    let state = TrackingState::default();

    let result = run_worker_process_with_dependencies(
        &mut reader,
        &mut writer,
        WorkerDependencies {
            authenticator_factory: &StubFactory {
                state: state.clone(),
                auth_result: Ok(()),
                open_ok: true,
                open_panics: false,
                pam_username: "caue",
            },
            identity_resolver: &StubIdentityResolver {
                state: state.clone(),
                result: Ok(identity()),
                last_username: Arc::new(Mutex::new(None)),
            },
            supplementary_groups_resolver: &StubGroupsResolver {
                state: state.clone(),
                result: Ok(vec![]),
                last_username: Arc::new(Mutex::new(None)),
            },
            session_child_runner_factory: &StubChildFactory {
                state: state.clone(),
                result: Ok(()),
            },
            logind_resolver: &ExistingSessionLogind,
            virtual_terminal_allocator: &StubVtAllocator,
            runtime_dir_validator: &StubRuntimeDirValidator,
            selinux_context_manager: &StubSelinux,
            payload_scope_manager: &StubPayloadScopeManager,
            launch_phase_gate: &crate::runtime::NoopLaunchPhaseGate,
        },
    );

    assert!(result.is_err());
    let response: WorkerEnvelope<WorkerResponse> =
        serde_json::from_slice(&writer[..writer.len() - 1]).expect("response should parse");
    assert_eq!(
        response.message,
        WorkerResponse::SessionFailed {
            code: WorkerSessionFailureCode::WorkerAlreadyInLogindSession,
        }
    );
    assert_eq!(state.authenticate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.open_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.child_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn pam_worker_rejects_mismatched_and_blocked_trusted_profile_before_nss_or_pam() {
    let connection = niralis_session::LoginRequestBinding {
        connection_id: "conn-worker".into(),
        connection_epoch: 1,
        request_id: 2,
        seat: "seat0".into(),
    };
    let identity = niralis_session::WorkerTransactionIdentity {
        transaction_id: "fixture-worker".into(),
        admission_attempt_id: 1,
        lifecycle_id: "fixture-worker".into(),
        seat: "seat0".into(),
        seat_generation: 2,
        stage: niralis_session::WORKER_TRANSACTION_STAGE_RESERVED.into(),
    };
    let contract = niralis_session::TrustedProfileExecContract {
        contract_version: niralis_session::TRUSTED_PROFILE_EXEC_CONTRACT_VERSION,
        authority_id: 77,
        catalog_generation: 1,
        session_id: 88,
        desktop_entry_identity: niralis_session::SerializedFileIdentity {
            device: 1,
            inode: 2,
            size: 32,
            modified_ns: Some(1),
        },
        desktop_entry_digest: [0x11; 32],
        profile_id: "niri-direct".into(),
        profile_version: 1,
        digest_algorithm: niralis_session::SessionPlanDigestAlgorithm::Sha256,
        profile_path: b"/etc/niralis/profiles/niri.json".to_vec(),
        profile_identity: niralis_session::SerializedFileIdentity {
            device: 1,
            inode: 3,
            size: 64,
            modified_ns: Some(1),
        },
        profile_digest: [0x22; 32],
        executable: b"/bin/true".to_vec(),
        executable_identity: niralis_session::SerializedFileIdentity {
            device: 1,
            inode: 4,
            size: 128,
            modified_ns: Some(1),
        },
        executable_digest: [0x33; 32],
        argv: vec![b"/bin/true".to_vec()],
        request_binding: connection.clone(),
        request_attempt_id: 55,
        pre_admission_seat_generation: 1,
        transaction: None,
    };
    let mut matched_plan =
        niralis_session::SessionExecPlan::trusted_profile(b"/niri.desktop".to_vec(), contract);
    matched_plan
        .bind_worker_transaction(&identity, Some(&connection))
        .unwrap();

    let mut mismatched_identity = identity.clone();
    mismatched_identity.transaction_id = "other-worker".into();
    mismatched_identity.lifecycle_id = "other-worker".into();

    let mut stripped_json = serde_json::to_value(&matched_plan).unwrap();
    stripped_json.as_object_mut().unwrap().remove("mode");
    stripped_json
        .as_object_mut()
        .unwrap()
        .remove("trusted_profile");
    let stripped_plan = serde_json::from_value(stripped_json).unwrap();
    for (tx, plan) in [
        (mismatched_identity, matched_plan.clone()),
        (identity.clone(), matched_plan),
        (identity.clone(), stripped_plan),
    ] {
        let mut envelope = request();
        if let niralis_session::WorkerRequest::PamSession(ref mut pam) = envelope.message {
            pam.expected_launch_mode = niralis_session::SessionExecPlanMode::TrustedProfile;
            pam.connection = Some(connection.clone());
            *pam.transaction = tx;
            *pam.launch_plan = plan;
        }
        let mut reader = Cursor::new(format!("{}\n", serde_json::to_string(&envelope).unwrap()));
        let mut writer = Vec::new();
        let state = TrackingState::default();
        let result = run_worker_process_with_dependencies(
            &mut reader,
            &mut writer,
            WorkerDependencies {
                authenticator_factory: &StubFactory {
                    state: state.clone(),
                    auth_result: Ok(()),
                    open_ok: true,
                    open_panics: false,
                    pam_username: "caue",
                },
                identity_resolver: &StubIdentityResolver {
                    state: state.clone(),
                    result: Ok(self::identity()),
                    last_username: Arc::new(Mutex::new(None)),
                },
                supplementary_groups_resolver: &StubGroupsResolver {
                    state: state.clone(),
                    result: Ok(vec![]),
                    last_username: Arc::new(Mutex::new(None)),
                },
                session_child_runner_factory: &StubChildFactory {
                    state: state.clone(),
                    result: Ok(()),
                },
                logind_resolver: &StubLogind::default(),
                virtual_terminal_allocator: &StubVtAllocator,
                runtime_dir_validator: &StubRuntimeDirValidator,
                selinux_context_manager: &StubSelinux,
                payload_scope_manager: &StubPayloadScopeManager,
                launch_phase_gate: &crate::runtime::NoopLaunchPhaseGate,
            },
        );
        assert!(result.is_err());
        let response: WorkerEnvelope<WorkerResponse> =
            serde_json::from_slice(&writer[..writer.len() - 1]).expect("response should parse");
        assert_eq!(
            response.message,
            WorkerResponse::SessionFailed {
                code: WorkerSessionFailureCode::LaunchSpecMalformed,
            }
        );
        assert_eq!(state.resolve_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.authenticate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.open_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.child_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn worker_v16_rejects_v15_before_nss_or_pam() {
    let mut old = request();
    old.version = 15;
    let mut reader = Cursor::new(format!("{}\n", serde_json::to_string(&old).unwrap()));
    let mut writer = Vec::new();
    let state = TrackingState::default();
    let result = run_worker_process_with_dependencies(
        &mut reader,
        &mut writer,
        WorkerDependencies {
            authenticator_factory: &StubFactory {
                state: state.clone(),
                auth_result: Ok(()),
                open_ok: true,
                open_panics: false,
                pam_username: "caue",
            },
            identity_resolver: &StubIdentityResolver {
                state: state.clone(),
                result: Ok(identity()),
                last_username: Arc::new(Mutex::new(None)),
            },
            supplementary_groups_resolver: &StubGroupsResolver {
                state: state.clone(),
                result: Ok(vec![]),
                last_username: Arc::new(Mutex::new(None)),
            },
            session_child_runner_factory: &StubChildFactory {
                state: state.clone(),
                result: Ok(()),
            },
            logind_resolver: &StubLogind::default(),
            virtual_terminal_allocator: &StubVtAllocator,
            runtime_dir_validator: &StubRuntimeDirValidator,
            selinux_context_manager: &StubSelinux,
            payload_scope_manager: &StubPayloadScopeManager,
            launch_phase_gate: &crate::runtime::NoopLaunchPhaseGate,
        },
    );
    assert!(result.is_err());
    let response: WorkerEnvelope<WorkerResponse> =
        serde_json::from_slice(&writer[..writer.len() - 1]).unwrap();
    assert!(matches!(
        response.message,
        WorkerResponse::Rejected {
            code: niralis_session::WorkerErrorCode::UnsupportedVersion
        }
    ));
    assert_eq!(state.authenticate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.child_calls.load(Ordering::SeqCst), 0);
}
