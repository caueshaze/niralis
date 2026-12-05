impl AttemptCancelState {
    pub(crate) fn begin_owner_transfer(&self, owner:&crate::i1c_owner::OwnedCapture, pid:u32)
        -> Result<crate::launcher::CapabilityDisposalBinding, AttemptCancelError> {
        let mut x = self.inner.lock().map_err(|_| AttemptCancelError::Terminal)?;
        if x.phase != AttemptCancelPhase::PayloadPreparationInFlight
            || x.operation.is_some() || x.pending_executable.is_some()
            || x.remote_executable_unconfirmed || x.direct_executable_unconfirmed
            || pid == 0 || owner.binding() == [0;32] || owner.verity_digest() == [0;32] {
            return Err(AttemptCancelError::InvalidTransition);
        }
        x.direct_disposal_binding = Some(DirectCapabilityBinding {
            binding:owner.binding(),verity_digest:owner.verity_digest(),probe_pid:pid,
        });
        x.direct_executable_unconfirmed = true;
        x.remote_executable_unconfirmed = true;
        Ok(crate::launcher::CapabilityDisposalBinding::from_owner(owner,pid))
    }
}
