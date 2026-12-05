#[cfg(test)]
include!("cancellation_confirmation_tests.rs");

impl WorkerSupervisor {
    pub(super) fn claim_profile_reservation_outcome(
        &self,
        handoff: crate::profile_supervisor_candidate::AuthenticatedProfileLaunchHandoff,
    ) -> SupervisorCallOutcome<supervisor_loop::admission::AdmissionLease> {
        let (result, receiver) = mpsc::channel();
        if self
            .sender
            .send(WorkerSupervisorMessage::ClaimProfileReservation { handoff, result })
            .is_err()
        {
            return SupervisorCallOutcome::Indeterminate;
        }
        match receiver.recv_timeout(Duration::from_secs(7)) {
            Ok(Ok(transfer)) => match transfer.lock() {
                Ok(mut slot) => match slot.take() {
                    Some(lease) => SupervisorCallOutcome::Completed(lease),
                    None => SupervisorCallOutcome::Indeterminate,
                },
                Err(_) => SupervisorCallOutcome::Indeterminate,
            },
            Ok(Err(supervisor_loop::ReserveFailure::NoEffects(error))) => {
                SupervisorCallOutcome::Failed(error)
            }
            Ok(Err(supervisor_loop::ReserveFailure::Indeterminate)) | Err(_) => {
                SupervisorCallOutcome::Indeterminate
            }
        }
    }

    // Only the profile capability cleanup uses this tracked protocol. Results
    // live in the supervisor process and are not proof across a restart.
    #[cfg(test)]
    fn tracked_capability_abort(&self, lease: supervisor_loop::admission::PendingLifecycleLease) {
        let identity = lease.cleanup_identity();
        let (result, receiver) = mpsc::channel();
        let sent = match self
            .sender
            .send(WorkerSupervisorMessage::AbortPendingTracked { lease, result })
        {
            Ok(()) => true,
            Err(error) => {
                if let WorkerSupervisorMessage::AbortPendingTracked { lease, .. } = error.0 {
                    self.unsent_cleanup_authorities
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(lease);
                }
                false
            }
        };
        let completed = sent && matches!(receiver.recv_timeout(Duration::from_secs(7)), Ok(Ok(())));
        if !completed {
            let mut unresolved = self
                .unresolved_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !unresolved.contains(&identity) {
                unresolved.push(identity);
            }
        }
    }

    fn retry_unresolved_cleanup(&self) {
        let pending = {
            let mut unresolved = self
                .unresolved_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *unresolved)
        };
        let mut remaining = Vec::new();
        for identity in pending {
            let (result, receiver) = mpsc::channel();
            let sent = self
                .sender
                .send(WorkerSupervisorMessage::QueryPendingCleanup {
                    identity: identity.clone(),
                    resume: true,
                    result,
                })
                .is_ok();
            let completed = sent
                && matches!(
                    receiver.recv_timeout(Duration::from_secs(7)),
                    Ok(Some(Ok(())))
                );
            if !completed {
                remaining.push(identity);
            }
        }
        self.unresolved_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(remaining);
    }
}
