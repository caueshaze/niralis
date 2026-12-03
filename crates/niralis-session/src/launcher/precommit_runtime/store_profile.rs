impl PreCommitRuntimeStore {
    pub(crate) fn query_profile_retention(
        &self,
        binding: &crate::profile_supervisor_candidate::AttemptBinding,
    ) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        let Ok((disk, quarantined)) = load_records(&self.directory) else {
            return Outcome::Indeterminate;
        };
        if quarantined {
            return Outcome::Indeterminate;
        }
        let Some(record) = disk.get(&binding.lifecycle) else {
            return Outcome::Indeterminate;
        };
        if self.records.get(&binding.lifecycle) != Some(record) {
            return Outcome::Indeterminate;
        }
        match &record.profile_request {
            Some(expected) if expected == binding && record.capability_attempt => Outcome::Retained,
            _ => Outcome::Unavailable,
        }
    }

    pub(crate) fn record_profile_capture_intent(
        &mut self,
        binding: &PreCommitRuntimeBinding,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.ensure_current_authority(binding)?;
        if binding.record.stage != "reserved"
            || binding.record.sequence != 0
            || !binding.record.capability_attempt
            || binding.record.profile_request.is_none()
            || binding.record.worker_pid.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capture_intent requires reserved profile authority at sequence 0",
            ));
        }
        let next = self.update(binding.clone(), |record| {
            record.stage = "capture_intent".to_owned();
        })?;
        self.verify_profile_stage_on_disk(&next, "capture_intent", 1)?;
        Ok(next)
    }

    pub(crate) fn verify_profile_stage_on_disk(
        &self,
        binding: &PreCommitRuntimeBinding,
        expected_stage: &str,
        min_sequence: u64,
    ) -> io::Result<()> {
        self.ensure_current_authority(binding)?;
        let (disk, quarantined) = load_records(&self.directory)?;
        let record = disk
            .get(&binding.record.lifecycle_id)
            .ok_or_else(|| io::Error::other("missing precommit profile record on disk"))?;
        if quarantined
            || self.records.get(&binding.record.lifecycle_id) != Some(record)
            || !record.capability_attempt
            || record.profile_request.is_none()
            || record.stage != expected_stage
            || record.sequence != binding.authority.sequence
            || record.sequence < min_sequence
            || record.boot_id != recovery::current_boot_id()?
        {
            return Err(io::Error::other("precommit profile stage mismatch on disk"));
        }
        Ok(())
    }

    /// Verify the on-disk, restart-quarantined admission authority before a
    /// potential transfer. This check does not authorize sending on its own.
    pub(crate) fn verify_capability_retention(
        &self,
        lifecycle: &str,
        seat: &str,
        generation: u64,
        attempt_id: u64,
        worker_pid: u32,
    ) -> io::Result<()> {
        let (disk, quarantined) = load_records(&self.directory)?;
        let record = disk
            .get(lifecycle)
            .ok_or_else(|| io::Error::other("missing precommit record"))?;
        if quarantined
            || self.records.get(lifecycle) != Some(record)
            || !record.capability_attempt
            || record.handoff_committed
            || record.seat != seat
            || record.seat_generation != generation
            || record.admission_attempt_id != attempt_id
            || record.worker_pid != Some(worker_pid)
            || record.boot_id != recovery::current_boot_id()?
        {
            return Err(io::Error::other("precommit capability authority mismatch"));
        }
        Ok(())
    }
}
