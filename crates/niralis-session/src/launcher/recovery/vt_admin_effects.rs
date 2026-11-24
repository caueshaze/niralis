use super::*;

/// Administrative recovery restores terminal context and leaves the kernel
/// structure allocated because persisted records do not prove pre-open ownership.
pub(crate) fn retain_virtual_terminal_after_recovery(
    identity: &SupervisorVtIdentity,
) -> Result<(), SupervisorRecoveryError> {
    identity
        .execution_context
        .as_ref()
        .ok_or(SupervisorRecoveryError::VtIdentityChanged)?
        .authorizes_vt_recovery(&identity.seat, identity.number)
        .map_err(|_| SupervisorRecoveryError::VtIdentityChanged)?;
    super::recover_virtual_terminal(identity)
}
