    // Regressões NIR-I1C-LOGOUT: falha de consume_wakeup do observador após a
    // remoção coerente do cgroup não pode encerrar em InfrastructureFailure
    // sem revalidar o estado terminal vinculado à invocation. A prova de
    // vazio continua autoridade; sem prova suficiente, retém.

    fn run_graceful_leader_exit_case(
        configure: impl FnOnce(&mut EventScope),
    ) -> (SessionWaitResult, EventScope) {
        let signals = crate::termination::WorkerSignalFd::install().unwrap();
        set_worker_signal_fd(signals.as_raw_fd());
        set_supervisor_channel_fd(-1);
        let runner = EventRunner {
            pidfd: event_fd(),
            status: Mutex::new(Some(std::process::ExitStatus::from_raw(0))),
        };
        let mut scope = EventScope::new(runner.pidfd.as_raw_fd(), true, None);
        configure(&mut scope);
        write_event(runner.pidfd.as_raw_fd());
        let result = wait_for_session_with_grace(
            SessionWaitContext {
                listener: None,
                child_runner: &runner,
                worker_id: "worker".into(),
                session_pid: 1,
                session_pgid: 1,
                authoritative_scope: &scope,
                expected_control_uid: unsafe { libc::getuid() },
            },
            Duration::from_millis(100),
        )
        .unwrap();
        set_worker_signal_fd(-1);
        (result, scope)
    }

    #[test]
    fn observer_failure_with_terminal_scope_revalidates_to_candidate() {
        let _lock = lock_signal_tests();
        let (result, scope) = run_graceful_leader_exit_case(|scope| {
            scope.consume_fails = true;
        });
        assert!(matches!(
            result,
            SessionWaitResult::Graceful(
                crate::termination::GracefulTerminationOutcome::BoundaryTerminalCandidate {
                    cause: crate::termination::TerminationCause::LeaderExited(
                        crate::termination::LeaderExit::ExitedZero
                    ),
                    observation:
                        crate::termination::BoundaryTerminalObservation::CgroupEventRevalidated,
                    ..
                }
            )
        ));
        assert_eq!(scope.requests.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn observer_failure_with_populated_scope_retains_infrastructure_failure() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.cooperative = false;
            scope.consume_fails = true;
            write_event(scope.boundary_fd.as_raw_fd());
        });
        assert!(matches!(
            result,
            SessionWaitResult::Graceful(
                crate::termination::GracefulTerminationOutcome::InfrastructureFailure {
                    error: crate::termination::GracefulTerminationError::BoundaryObserver,
                    ..
                }
            )
        ));
    }

    #[test]
    fn observer_failure_with_replaced_invocation_requires_recovery() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.consume_fails = true;
            scope.observe_fail_after_first =
                Some(crate::payload_scope::PayloadScopeError::UnitReplaced);
        });
        assert!(matches!(
            result,
            SessionWaitResult::Graceful(
                crate::termination::GracefulTerminationOutcome::RecoveryRequired {
                    reason: crate::termination::RecoveryReason::BoundaryIdentityChanged,
                    ..
                }
            )
        ));
    }

    #[test]
    fn observer_failure_with_unavailable_invocation_revalidates_to_candidate() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.consume_fails = true;
            scope.observe_fail_after_first =
                Some(crate::payload_scope::PayloadScopeError::InvocationUnavailable);
        });
        assert!(matches!(
            result,
            SessionWaitResult::Graceful(
                crate::termination::GracefulTerminationOutcome::BoundaryTerminalCandidate {
                    cause: crate::termination::TerminationCause::LeaderExited(
                        crate::termination::LeaderExit::ExitedZero
                    ),
                    observation:
                        crate::termination::BoundaryTerminalObservation::CgroupEventRevalidated,
                    ..
                }
            )
        ));
    }

    fn run_forced_observer_case(
        configure: impl FnOnce(&mut EventScope),
    ) -> (crate::termination::ForcedTerminationOutcome, EventScope) {
        let signals = crate::termination::WorkerSignalFd::install().unwrap();
        set_worker_signal_fd(signals.as_raw_fd());
        set_supervisor_channel_fd(-1);
        let runner = EventRunner {
            pidfd: event_fd(),
            status: Mutex::new(None),
        };
        let mut scope = EventScope::new(runner.pidfd.as_raw_fd(), false, None);
        configure(&mut scope);
        let outcome = wait_for_forced_cleanup(
            ForcedWaitContext {
                listener: None,
                child_runner: &runner,
                worker_id: "worker",
                session_pid: 1,
                session_pgid: 1,
                authoritative_scope: &scope,
                expected_control_uid: unsafe { libc::getuid() },
            },
            crate::termination::TerminationCause::InternalTerminateRequest,
            Some(crate::termination::LeaderExit::KilledBySignal(libc::SIGKILL)),
            Duration::from_millis(100),
        );
        set_worker_signal_fd(-1);
        (outcome, scope)
    }

    #[test]
    fn forced_observer_failure_with_terminal_scope_uses_empty_proof() {
        let _lock = lock_signal_tests();
        let (outcome, _scope) = run_forced_observer_case(|scope| {
            scope.consume_fails = true;
            scope.terminal_flip_at_call = Some(1);
            write_event(scope.boundary_fd.as_raw_fd());
        });
        assert!(matches!(
            outcome,
            crate::termination::ForcedTerminationOutcome::BoundaryEmpty {
                leader_exit: crate::termination::LeaderExit::KilledBySignal(libc::SIGKILL),
                ..
            }
        ));
    }

    #[test]
    fn forced_observer_failure_without_terminal_scope_retains_infrastructure_failure() {
        let _lock = lock_signal_tests();
        let (outcome, _scope) = run_forced_observer_case(|scope| {
            scope.consume_fails = true;
            write_event(scope.boundary_fd.as_raw_fd());
        });
        assert!(matches!(
            outcome,
            crate::termination::ForcedTerminationOutcome::InfrastructureFailure {
                stage: crate::termination::ForcedTerminationStage::BoundaryObservation,
                error: crate::termination::ForcedTerminationError::BoundaryObserver,
                ..
            }
        ));
    }
