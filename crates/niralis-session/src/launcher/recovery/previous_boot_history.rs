use super::super::*;
use super::types::*;

/// Read-only history; it has no conversion into a SameBoot permit or VT effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoricalConsoleContext {
    pub(crate) seat: String,
    pub(crate) target_vt_for_inspection: Option<u32>,
}
impl PreviousBootRecoveryRecord {
    pub(crate) fn historical_console_context(&self) -> HistoricalConsoleContext {
        let target_vt_for_inspection = match &self.record.console_identity {
            DurableConsoleIdentity::VtBacked(context) => Some(context.target.number),
            DurableConsoleIdentity::NonVt(_) => None,
            DurableConsoleIdentity::LegacyInsufficientConsoleIdentity => self.record.target_vt,
        };
        HistoricalConsoleContext {
            seat: self.record.seat.clone(),
            target_vt_for_inspection,
        }
    }
}
