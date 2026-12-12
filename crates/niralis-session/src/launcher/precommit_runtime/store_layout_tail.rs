impl PreCommitRuntimeStore {
    pub(crate) fn startup_capture_state(&self) -> Result<niralis_discovery::ProfileCaptureStartupState, crate::SessionError> {
        match self.startup_failure {
            Some(PreCommitStartupFailure::InvalidRecords) => return Err(crate::SessionError::PersistentRecoveryInvalid),
            Some(PreCommitStartupFailure::Infrastructure) => return Err(crate::SessionError::PersistentRecoveryUnavailable),
            None => {}
        }
        Ok(if self.startup_quarantined || self.has_capability_record() {
            niralis_discovery::ProfileCaptureStartupState::RecoveryCaptureBlocked
        } else { niralis_discovery::ProfileCaptureStartupState::Ready })
    }

    pub(crate) fn mark_handoff_committed(
        &mut self,
        binding: PreCommitRuntimeBinding,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.update(binding, |record| {
            record.stage = "handoff_started".to_owned();
            record.handoff_committed = true;
        })
    }

    pub(crate) fn remove(&mut self, binding: &PreCommitRuntimeBinding) -> io::Result<()> {
        self.ensure_current_authority(binding)?;
        if binding.record.disposal_required
            && !binding.record.handoff_committed
            && !self.has_reconstructible_disposal_proof(&binding.record)
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "capability disposal proof required"));
        }
        fs::remove_file(self.record_path(&binding.record.lifecycle_id)?)?;
        sync_directory(&self.directory)?;
        self.records.remove(&binding.record.lifecycle_id);
        Ok(())
    }

    pub(crate) fn has_capability_record(&self) -> bool {
        self.records.values().any(|record| record.capability_attempt)
    }

    pub(crate) fn startup_quarantined(&self) -> bool {
        self.startup_quarantined
    }

    pub(crate) fn seat_startup_quarantined(&self, seat: &str) -> bool {
        self.startup_quarantined_seats.contains(seat)
    }

    pub(super) fn remove_record_by_id(&mut self, lifecycle_id: &str) -> io::Result<()> {
        fs::remove_file(self.record_path(lifecycle_id)?)?;
        sync_directory(&self.directory)?;
        self.records.remove(lifecycle_id);
        Ok(())
    }

    pub(super) fn record_path(&self, lifecycle_id: &str) -> io::Result<PathBuf> {
        validate_lifecycle_id(lifecycle_id)?;
        Ok(self.directory.join(format!("{lifecycle_id}.json")))
    }

    pub(super) fn commit(&mut self, record: PreCommitRuntimeRecord) -> io::Result<()> {
        validate_record(&record)?;
        let path = self.record_path(&record.lifecycle_id)?;
        #[cfg(test)]
        self.evaluate_persistence_failpoint(&record)?;
        let tmp = filesystem::temporary_record_path(&self.directory, &record.lifecycle_id);
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_PRECOMMIT_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "precommit runtime record too large",
            ));
        }
        let mut file = filesystem::open_temporary_record(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        #[cfg(test)]
        if record.stage == "reserved" && std::mem::take(&mut self.fail_after_reserved_rename) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        sync_directory(&self.directory)?;
        self.records.insert(record.lifecycle_id.clone(), record);
        Ok(())
    }

    fn update(
        &mut self,
        binding: PreCommitRuntimeBinding,
        mut apply: impl FnMut(&mut PreCommitRuntimeRecord),
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.ensure_current_authority(&binding)?;
        let mut current = self
            .records
            .get(&binding.record.lifecycle_id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "precommit runtime record"))?;
        current.sequence = current.sequence.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "precommit sequence overflow")
        })?;
        apply(&mut current);
        self.commit(current.clone())?;
        Ok(PreCommitRuntimeBinding {
            authority: self.binding_for(&current)?,
            record: current,
        })
    }

    fn binding_for(
        &self,
        record: &PreCommitRuntimeRecord,
    ) -> io::Result<PreCommitRuntimeAuthority> {
        let metadata = fs::symlink_metadata(self.record_path(&record.lifecycle_id)?)?;
        Ok(PreCommitRuntimeAuthority {
            lifecycle_id: record.lifecycle_id.clone(),
            seat_generation: record.seat_generation,
            boot_id: record.boot_id.clone(),
            sequence: record.sequence,
            file: PreCommitRecordFileIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
                links: metadata.nlink(),
            },
        })
    }

    fn ensure_current_authority(&self, binding: &PreCommitRuntimeBinding) -> io::Result<()> {
        let current = self
            .records
            .get(&binding.record.lifecycle_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "precommit runtime record"))?;
        if current.sequence != binding.authority.sequence
            || current.seat_generation != binding.authority.seat_generation
            || current.boot_id != binding.authority.boot_id
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "precommit runtime authority mismatch",
            ));
        }
        let metadata = fs::symlink_metadata(self.record_path(&binding.record.lifecycle_id)?)?;
        if metadata.dev() != binding.authority.file.device
            || metadata.ino() != binding.authority.file.inode
            || metadata.nlink() != binding.authority.file.links
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "precommit runtime file identity changed",
            ));
        }
        Ok(())
    }
}
