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
            startup_failure: startup_quarantined.then_some(PreCommitStartupFailure::InvalidRecords),
            startup_quarantined_seats: Default::default(),
            #[cfg(test)]
            fail_after_reserved_rename: false,
            #[cfg(test)]
            failpoint: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn create_reserved(
        &mut self,
        lifecycle_id: &str,
        attempt_id: u64,
        seat: &str,
        seat_generation: u64,
    ) -> io::Result<PreCommitRuntimeBinding> {
        self.create_reserved_with_capability(lifecycle_id, attempt_id, seat, seat_generation, false)
    }

    #[cfg(test)]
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
            disposal_required: false,
            disposal_request_id: None,
            disposal_transfer: None,
            disposal_proof: None,
        };
        validate_record(&record)?;
        self.commit(record.clone())?;
        Ok(PreCommitRuntimeBinding {
            authority: self.binding_for(&record)?,
            record,
        })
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

}
include!("store_layout_tail.rs");


include!("store_profile.rs");
