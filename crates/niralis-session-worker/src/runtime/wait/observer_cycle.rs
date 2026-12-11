        if fds[5].revents != 0 {
            let Some(boundary_observer) = observer.as_mut() else {
                return Ok(SessionWaitResult::Graceful(
                    coordinator.infrastructure(GracefulTerminationError::BoundaryObserver),
                ));
            };
            if boundary_observer.consume_wakeup().is_err() {
                // The cgroup may be removed once the pinned invocation is
                // terminal (same race as the leader-exit fast path above).
                // Revalidate the invocation-bound terminal state instead of
                // classifying the late observer failure as infrastructure;
                // the empty proof remains the authority for emptiness.
                match authoritative_scope.boundary_appears_terminal() {
                    Ok(true)
                    | Err(crate::payload_scope::PayloadScopeError::InvocationUnavailable) => {
                        emit_fixture_event("BoundaryCandidate");
                        return Ok(SessionWaitResult::Graceful(
                            coordinator.boundary_candidate(
                                BoundaryTerminalObservation::CgroupEventRevalidated,
                            ),
                        ));
                    }
                    Ok(false) => {
                        return Ok(SessionWaitResult::Graceful(
                            coordinator.infrastructure(GracefulTerminationError::BoundaryObserver),
                        ));
                    }
                    Err(error) => {
                        return Ok(SessionWaitResult::Graceful(coordinator.scope_error(error)))
                    }
                }
            }
            match authoritative_scope.boundary_appears_terminal() {
                Ok(true) => {
                    emit_fixture_event("BoundaryCandidate");
                    return Ok(SessionWaitResult::Graceful(coordinator.boundary_candidate(
                        BoundaryTerminalObservation::CgroupEventRevalidated,
                    )));
                }
                Ok(false) => {}
                Err(error) => {
                    return Ok(SessionWaitResult::Graceful(coordinator.scope_error(error)))
                }
            }
        }
