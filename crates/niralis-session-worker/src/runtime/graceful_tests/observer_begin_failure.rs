    // Regressões NIR-I1C-LOGOUT (begin): se o cgroup já foi removido quando o
    // encerramento começa, criar o observador ou ler os membros pode falhar
    // antes de qualquer armamento. Com o terminal revalidado vinculado à
    // invocation o desfecho é candidato (a prova decide); sem prova, retém.

    #[test]
    fn observer_create_failure_with_terminal_scope_revalidates_to_candidate() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.observer_create_fails = true;
            scope.terminal_flip_at_call = Some(1);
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

    #[test]
    fn observer_create_failure_without_terminal_scope_retains_infrastructure_failure() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.observer_create_fails = true;
        });
        assert!(matches!(
            result,
            SessionWaitResult::Graceful(
                crate::termination::GracefulTerminationOutcome::InfrastructureFailure {
                    error: crate::termination::GracefulTerminationError::ScopeOperation(
                        crate::payload_scope::PayloadScopeError::TransportFailure
                    ),
                    ..
                }
            )
        ));
    }

    #[test]
    fn termination_request_failure_with_terminal_scope_revalidates_to_candidate() {
        let _lock = lock_signal_tests();
        let (result, _scope) = run_graceful_leader_exit_case(|scope| {
            scope.fail = Some(crate::payload_scope::PayloadScopeError::InvalidMembership);
            scope.terminal_flip_at_call = Some(1);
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

    #[test]
    fn forced_observer_create_failure_with_terminal_scope_uses_empty_proof() {
        let _lock = lock_signal_tests();
        let (outcome, _scope) = run_forced_observer_case(|scope| {
            scope.observer_create_fails = true;
            scope.terminal_flip_at_call = Some(0);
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
    fn forced_observer_create_failure_without_terminal_scope_retains_infrastructure_failure() {
        let _lock = lock_signal_tests();
        let (outcome, _scope) = run_forced_observer_case(|scope| {
            scope.observer_create_fails = true;
        });
        assert!(matches!(
            outcome,
            crate::termination::ForcedTerminationOutcome::InfrastructureFailure {
                stage: crate::termination::ForcedTerminationStage::BoundaryObservation,
                error: crate::termination::ForcedTerminationError::ScopeOperation(
                    crate::payload_scope::PayloadScopeError::TransportFailure
                ),
                ..
            }
        ));
    }
