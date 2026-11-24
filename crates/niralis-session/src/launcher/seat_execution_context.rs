use super::*;

#[allow(dead_code)]
impl ValidatedSeatExecutionContext {
    pub(in crate::launcher) fn new(
        seat: String,
        seat_generation: u64,
        lifecycle_id: String,
        console: SeatConsoleBinding,
        inventory: ValidatedSeatDeviceInventory,
    ) -> Result<Self, SeatExecutionContextError> {
        if seat.is_empty()
            || seat_generation == 0
            || lifecycle_id.is_empty()
            || inventory.seat != seat
            || inventory.seat_generation != seat_generation
        {
            return Err(SeatExecutionContextError::ForeignSeat);
        }
        let (owner, generation, matches) = match &console {
            SeatConsoleBinding::VtBacked(vt) => (
                &vt.logind_owner,
                vt.discovery_generation,
                vt.matches(&seat, seat_generation, &lifecycle_id),
            ),
            SeatConsoleBinding::NonVt(non_vt) => (
                &non_vt.logind_owner,
                non_vt.discovery_generation,
                non_vt.seat == seat
                    && non_vt.seat_generation == seat_generation
                    && non_vt.lifecycle_id == lifecycle_id,
            ),
        };
        if !matches
            || owner != &inventory.logind_owner
            || generation != inventory.discovery_generation
        {
            return Err(SeatExecutionContextError::ForeignSeat);
        }
        Ok(Self {
            seat,
            seat_generation,
            lifecycle_id,
            logind_owner: owner.clone(),
            console,
            inventory,
        })
    }
    pub(in crate::launcher) fn require_current(
        &self,
        seat: &str,
        generation: u64,
        lifecycle_id: &str,
    ) -> Result<(), SeatExecutionContextError> {
        if self.seat != seat || self.lifecycle_id != lifecycle_id {
            return Err(SeatExecutionContextError::ForeignSeat);
        }
        if self.seat_generation != generation {
            return Err(SeatExecutionContextError::StaleGeneration);
        }
        Ok(())
    }
    pub(in crate::launcher) fn vt_binding(
        &self,
    ) -> Result<&ValidatedVtBinding, SeatExecutionContextError> {
        match &self.console {
            SeatConsoleBinding::VtBacked(binding) => Ok(binding),
            SeatConsoleBinding::NonVt(_) => Err(SeatExecutionContextError::NonVt),
        }
    }
    pub(in crate::launcher) fn contains_device(&self, device: &SeatDeviceIdentity) -> bool {
        self.inventory.contains(device)
    }
    pub(in crate::launcher) fn authorizes_vt_recovery(
        &self,
        seat: &str,
        vt_number: u32,
    ) -> Result<(), SeatExecutionContextError> {
        let binding = self.vt_binding()?;
        if binding.seat != seat || binding.vt_number != vt_number {
            return Err(SeatExecutionContextError::ForeignSeat);
        }
        Ok(())
    }
}
