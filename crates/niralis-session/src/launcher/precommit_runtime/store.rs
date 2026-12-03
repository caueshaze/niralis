use super::*;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

impl Drop for PreCommitRuntimeStore {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl PreCommitRuntimeStore {
    pub(crate) fn open(
        directory: impl AsRef<Path>,
        lock_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        let (directory, directory_handle) =
            pin_directory(directory.as_ref()).inspect_err(|error| {
                log_open_failure(
                    "admission-store",
                    "open-directory",
                    "records-directory",
                    error,
                );
            })?;
        let lock = open_secure_lock(lock_path.as_ref()).inspect_err(|error| {
            log_open_failure("admission-store", "open-lock", "admission-lock", error);
        })?;
        let (records, startup_quarantined) = load_records(&directory).inspect_err(|error| {
            log_open_failure(
                "admission-store",
                "read-records",
                "records-directory",
                error,
            );
        })?;
        Ok(Self {
            directory: directory.clone(),
            _directory_handle: directory_handle,
            _lock: lock,
            records,
            startup_quarantined,
            startup_quarantined_seats: Default::default(),
            #[cfg(test)]
            fail_after_reserved_rename: false,
            #[cfg(test)]
            failpoint: None,
        })
    }

    /// Profile owner requires the existing exclusive store lock. Unknown or
    /// pre-existing records remain retained; no operation here publishes free.
    #[cfg(feature = "supervisor-test-fixtures")]
    pub(crate) fn reserve_capability_exclusive(&mut self, lifecycle: &str, attempt: u64, seat: &str, generation: u64) -> io::Result<()> {
        if self.startup_quarantined || !self.records.is_empty() {
            return Err(io::Error::other("seat retained or recovery uncertain"));
        }
        self.create_reserved_with_capability(lifecycle, attempt, seat, generation, true)?;
        Ok(())
    }

    pub(crate) fn create_reserved(
        &mut self,
        lifecycle_id: &str,
        attempt_id: u64,
        seat: &str,
        seat_generation: u64,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.create_reserved_with_capability(lifecycle_id, attempt_id, seat, seat_generation, false)
    }

    pub(crate) fn create_reserved_with_capability(
        &mut self,
        lifecycle_id: &str,
        attempt_id: u64,
        seat: &str,
        seat_generation: u64,
        capability_attempt: bool,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.create_reserved_bound(lifecycle_id, attempt_id, seat, seat_generation, capability_attempt, None)
    }

    pub(crate) fn create_reserved_bound(
        &mut self, lifecycle_id: &str, attempt_id: u64, seat: &str, seat_generation: u64,
        capability_attempt: bool, profile_request: Option<crate::profile_supervisor_candidate::AttemptBinding>,
    ) -> io::Result<PreCommitRuntimeBinding> {
        if self.records.contains_key(lifecycle_id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate precommit lifecycle",
            ));
        }
        let boot_id = recovery::current_boot_id()?;
        let record = PreCommitRuntimeRecord {
            format_version: if profile_request.is_some() {
                PROFILE_REQUEST_FORMAT_VERSION
            } else if capability_attempt {
                CAPABILITY_PRECOMMIT_FORMAT_VERSION
            } else {
                PRECOMMIT_FORMAT_VERSION
            },
            transaction_id: lifecycle_id.to_owned(),
            admission_attempt_id: attempt_id,
            lifecycle_id: lifecycle_id.to_owned(),
            seat: seat.to_owned(),
            seat_generation,
            boot_id,
            stage: "reserved".to_owned(),
            worker_pid: None,
            worker_starttime: None,
            worker_executable: None,
            channel_worker_id: None,
            sequence: 0,
            handoff_committed: false,
            capability_attempt,
            profile_request,
        };
        validate_record(&record)?;
        self.commit(record.clone())?;
        Ok(PreCommitRuntimeBinding {
            authority: self.binding_for(&record)?,
            record,
        })
    }

    pub(crate) fn query_profile_retention(&self, binding: &crate::profile_supervisor_candidate::AttemptBinding) -> crate::profile_supervisor_candidate::ProfileReservationOutcome {
        use crate::profile_supervisor_candidate::ProfileReservationOutcome as Outcome;
        let Ok((disk, quarantined)) = load_records(&self.directory) else { return Outcome::Indeterminate; };
        if quarantined { return Outcome::Indeterminate; }
        let Some(record) = disk.get(&binding.lifecycle) else { return Outcome::Indeterminate; };
        if self.records.get(&binding.lifecycle) != Some(record) { return Outcome::Indeterminate; }
        match &record.profile_request {
            Some(expected) if expected == binding && record.capability_attempt => Outcome::Retained,
            _ => Outcome::Unavailable,
        }
    }

    /// Verify the on-disk, restart-quarantined admission authority before a
    /// potential transfer. This check does not authorize sending on its own.
    pub(crate) fn verify_capability_retention(
        &self, lifecycle: &str, seat: &str, generation: u64, attempt_id: u64, worker_pid: u32,
    ) -> io::Result<()> {
        let (disk, quarantined) = load_records(&self.directory)?;
        let record = disk.get(lifecycle).ok_or_else(|| io::Error::other("missing precommit record"))?;
        if quarantined || self.records.get(lifecycle) != Some(record)
            || !record.capability_attempt || record.handoff_committed
            || record.seat != seat || record.seat_generation != generation
            || record.admission_attempt_id != attempt_id || record.worker_pid != Some(worker_pid)
            || record.boot_id != recovery::current_boot_id()?
        { return Err(io::Error::other("precommit capability authority mismatch")); }
        Ok(())
    }

    pub(crate) fn update_stage(
        &mut self,
        binding: PreCommitRuntimeBinding,
        stage: &'static str,
        worker_id: Option<&str>,
        worker_pid: Option<u32>,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.update(binding, |record| {
            record.stage = stage.to_owned();
            if let Some(id) = worker_id {
                record.channel_worker_id = Some(id.to_owned());
            }
            if let Some(pid) = worker_pid {
                record.worker_pid = Some(pid);
                record.worker_starttime = proc_starttime(pid);
                record.worker_executable = proc_executable(pid);
            }
        })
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
