impl SupervisorLoopState {
    fn handle_registration_message(&mut self, message: WorkerSupervisorMessage) {
        let WorkerSupervisorMessage::Register {
                capability_unconfirmed,
                #[cfg(feature = "supervisor-test-fixtures")]
                fixture_drop_reply,
                #[cfg(feature = "supervisor-test-fixtures")]
                fixture_mismatch_registration,
                admission_transaction,
                runtime_id,
                supervisor_channel,
                #[cfg(any(
                    test,
                    feature = "integration-test-control",
                    feature = "supervisor-test-fixtures"
                ))]
                fixture_supervisor_transport,
                #[cfg(any(
                    test,
                    feature = "integration-test-control",
                    feature = "supervisor-test-fixtures"
                ))]
                fixture_inherited_supervisor_control,
                session,
                session_pid,
                session_pgid,
                worker_id,
                logind_session_id,
                payload_scope,
                registration_nonce,
                control_path,
                control_dir,
                control_sender,
                result, } = message else { unreachable!("registration message required") };
                #[cfg(feature = "supervisor-test-fixtures")]
                let worker_id = if fixture_mismatch_registration {
                    format!("{worker_id}-mismatch")
                } else {
                    worker_id
                };
                let fence_key = worker_id.clone();
                let registration = self.register_running(RunningRegistration {
                    capability_unconfirmed,
                    admission_transaction: *admission_transaction,
                    runtime_id,
                    supervisor_channel,
                    #[cfg(any(
                        test,
                        feature = "integration-test-control",
                        feature = "supervisor-test-fixtures"
                    ))]
                    fixture_supervisor_transport,
                    #[cfg(any(
                        test,
                        feature = "integration-test-control",
                        feature = "supervisor-test-fixtures"
                    ))]
                    fixture_inherited_supervisor_control,
                    session,
                    session_pid,
                    session_pgid,
                    worker_id,
                    logind_session_id,
                    payload_scope,
                    registration_nonce,
                    control_path,
                    control_dir,
                    control_sender,
                });
                #[cfg(feature = "supervisor-test-fixtures")]
                if fixture_drop_reply && registration.is_ok() {
                    drop(result);
                } else {
                    if registration.is_ok() {
                        self.profile_capture_fences.remove(&fence_key);
                    }
                    let _ = result.send(registration);
                }
                #[cfg(not(feature = "supervisor-test-fixtures"))]
                {
                    if registration.is_ok() {
                        self.profile_capture_fences.remove(&fence_key);
                    }
                    let _ = result.send(registration);
                }
    }
}
