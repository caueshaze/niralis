impl PreCommitRuntimeStore {
    #[allow(dead_code)]
    pub(crate) fn mark_disposal_required(
        &mut self,
        binding: PreCommitRuntimeBinding,
        attempt: crate::attempt_cancel::AttemptCancelIdentity,
        transfer: CapabilityDisposalBinding,
    ) -> io::Result<PreCommitRuntimeBinding> {
        if !binding.record.capability_attempt
            || binding.record.profile_request.is_none()
            || binding.record.handoff_committed
            || binding.record.worker_pid.is_none()
            || attempt.request_id == 0
            || attempt.attempt_id != binding.record.admission_attempt_id
            || transfer.binding == [0; 32]
            || transfer.verity_digest == [0; 32]
            || transfer.probe_pid == 0
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "disposal authority unavailable"));
        }
        self.update(binding, |record| {
            record.disposal_required = true;
            record.disposal_request_id = Some(attempt.request_id);
            record.disposal_transfer = Some(transfer);
            record.format_version = CAPABILITY_DISPOSAL_FORMAT_VERSION;
            record.disposal_proof = None;
        })
    }

    // Intentionally dormant until a verified no-export producer is connected
    // to the direct-probe lifecycle; fixtures exercise the durable consumer.
    #[allow(dead_code)]
    pub(crate) fn persist_disposal_proof(
        &mut self,
        binding: PreCommitRuntimeBinding,
        proof: &crate::attempt_cancel::DirectCapabilityDisposalProof,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.ensure_current_authority(&binding)?;
        let request = binding.record.profile_request.as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing persisted attempt scope"))?;
        if !binding.record.disposal_required
            || binding.record.handoff_committed
            || proof.attempt().request_id == 0
            || Some(proof.attempt().request_id) != binding.record.disposal_request_id
            || binding.record.disposal_transfer != Some(CapabilityDisposalBinding {
                binding: proof.binding(),
                verity_digest: proof.verity_digest(),
                probe_pid: proof.probe_pid(),
            })
            || proof.attempt().attempt_id != binding.record.admission_attempt_id
            || proof.scope() != request
            || proof.binding() == [0; 32]
            || proof.verity_digest() == [0; 32]
            || proof.probe_pid() == 0
            || binding.record.worker_pid.is_none()
            || binding.record.worker_starttime.is_none()
            || binding.record.worker_executable.is_none()
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "disposal proof authority mismatch"));
        }
        let evidence = CapabilityDisposalEvidence {
            request_id: proof.attempt().request_id,
            attempt_id: proof.attempt().attempt_id,
            scope: proof.scope().clone(),
            binding: proof.binding(),
            verity_digest: proof.verity_digest(),
            probe_pid: proof.probe_pid(),
            worker_pid: binding.record.worker_pid.unwrap(),
            worker_starttime: binding.record.worker_starttime.unwrap(),
            worker_executable: binding.record.worker_executable.unwrap(),
            boot_id: binding.record.boot_id.clone(),
            local_reference_closed: true,
            both_exclusive_endpoints_closed: true,
            queued_references_discarded: true,
            probe_and_carriers_terminated: true,
            no_export_invariant_held: true,
        };
        self.update(binding, |record| {
            record.format_version = CAPABILITY_DISPOSAL_FORMAT_VERSION;
            record.stage = "capability_disposed".to_owned();
            record.disposal_required = true;
            record.disposal_proof = Some(evidence.clone());
        })
    }

    pub(super) fn has_reconstructible_disposal_proof(
        &self,
        record: &PreCommitRuntimeRecord,
    ) -> bool {
        record.disposal_required
            && record.disposal_proof.as_ref().is_some_and(|proof| {
                record.profile_request.as_ref() == Some(&proof.scope)
                    && Some(proof.request_id) == record.disposal_request_id
                    && record.disposal_transfer == Some(CapabilityDisposalBinding {
                        binding: proof.binding,
                        verity_digest: proof.verity_digest,
                        probe_pid: proof.probe_pid,
                    })
                    && proof.attempt_id == record.admission_attempt_id
                    && proof.scope.attempt == proof.attempt_id
                    && proof.scope.seat == record.seat
                    && proof.scope.lifecycle == record.lifecycle_id
                    && proof.scope.generation.wrapping_add(1) == record.seat_generation
                    && proof.worker_pid == record.worker_pid.unwrap_or(0)
                    && Some(proof.worker_starttime) == record.worker_starttime
                    && Some(proof.worker_executable) == record.worker_executable
                    && proof.boot_id == record.boot_id
                    && proof.probe_pid != 0
                    && proof.local_reference_closed
                    && proof.both_exclusive_endpoints_closed
                    && proof.queued_references_discarded
                    && proof.probe_and_carriers_terminated
                    && proof.no_export_invariant_held
            })
    }
}


pub(super) fn disposal_record_invalid(record: &PreCommitRuntimeRecord) -> bool {
    if record.disposal_required != record.disposal_request_id.is_some()
        || record.disposal_required != record.disposal_transfer.is_some()
        || record.disposal_request_id == Some(0)
        || record.disposal_transfer.is_some_and(|transfer| {
            transfer.binding == [0; 32]
                || transfer.verity_digest == [0; 32]
                || transfer.probe_pid == 0
        })
    {
        return true;
    }
    match (
        &record.disposal_proof,
        record.format_version,
        record.disposal_required,
    ) {
        (Some(proof), CAPABILITY_DISPOSAL_FORMAT_VERSION, true) => {
            let scope = record.profile_request.as_ref();
            proof.request_id == 0
                || Some(proof.request_id) != record.disposal_request_id
                || record.disposal_transfer != Some(CapabilityDisposalBinding {
                    binding: proof.binding,
                    verity_digest: proof.verity_digest,
                    probe_pid: proof.probe_pid,
                })
                || proof.attempt_id == 0
                || proof.attempt_id != record.admission_attempt_id
                || scope != Some(&proof.scope)
                || proof.scope.attempt != proof.attempt_id
                || proof.scope.seat != record.seat
                || proof.scope.lifecycle != record.lifecycle_id
                || proof.scope.generation.wrapping_add(1) != record.seat_generation
                || proof.probe_pid == 0
                || proof.worker_pid == 0
                || Some(proof.worker_pid) != record.worker_pid
                || Some(proof.worker_starttime) != record.worker_starttime
                || Some(proof.worker_executable) != record.worker_executable
                || proof.boot_id != record.boot_id
                || !proof.local_reference_closed
                || !proof.both_exclusive_endpoints_closed
                || !proof.queued_references_discarded
                || !proof.probe_and_carriers_terminated
                || !proof.no_export_invariant_held
        }
        (None, CAPABILITY_DISPOSAL_FORMAT_VERSION, true) => false,
        (
            None,
            PRECOMMIT_FORMAT_VERSION
                | CAPABILITY_PRECOMMIT_FORMAT_VERSION
                | PROFILE_REQUEST_FORMAT_VERSION,
            false,
        ) => false,
        _ => true,
    }
}
