//! Explicit v3 observation mode. It cannot represent login or attempt control.
use crate::{GreeterConnectionId, RequestId, SeatId, SessionInfo, UserInfo};
use serde::{Deserialize, Serialize};

pub const OBSERVATION_PROTOCOL_VERSION: u16 = 3;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationMode {
    ObservationOnly,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationValidity {
    SnapshotOnly,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatAvailability {
    Available,
    Occupied,
    RecoveryBlocked,
    SeatAbsent,
    UnknownIdentity,
    UnknownBackendUnavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAvailability {
    Ready,
    RecoveryCaptureBlocked,
    UnknownBackendUnavailable,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ObservationHandshakeResponse {
    pub protocol_version: u16,
    pub mode: ObservationMode,
    pub connection_id: GreeterConnectionId,
    pub connection_epoch: u64,
    pub seat: SeatId,
    pub availability: SeatAvailability,
    pub validity: ObservationValidity,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservationRequest {
    Status,
    GetUsers,
    GetSessions,
}
impl ObservationRequest {
    pub fn message_type(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::GetUsers => "get_users",
            Self::GetSessions => "get_sessions",
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationRequestEnvelope {
    pub protocol_version: u16,
    pub message_type: String,
    pub connection_id: GreeterConnectionId,
    pub connection_epoch: u64,
    pub request_id: RequestId,
    pub sequence: u64,
    pub seat: SeatId,
    pub payload_len: usize,
    pub payload: ObservationRequest,
}
impl ObservationRequestEnvelope {
    pub fn validate_shape(&self) -> Result<(), crate::EnvelopeError> {
        if self.protocol_version != OBSERVATION_PROTOCOL_VERSION {
            return Err(crate::EnvelopeError::UnsupportedVersion);
        }
        if self.sequence == 0 {
            return Err(crate::EnvelopeError::InvalidSequence);
        }
        if self.request_id.0 == 0 {
            return Err(crate::EnvelopeError::InvalidRequestId);
        }
        if self.message_type != self.payload.message_type() {
            return Err(crate::EnvelopeError::InvalidPayload);
        }
        let len = serde_json::to_vec(&self.payload)
            .map_err(|_| crate::EnvelopeError::InvalidPayload)?
            .len();
        if self.payload_len != len || len > crate::MAX_GREETER_PAYLOAD_BYTES {
            return Err(crate::EnvelopeError::InvalidPayload);
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ObservedSession {
    pub session: SessionInfo,
    pub availability: ProfileAvailability,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ObservationResult {
    Status { profiles: ProfileAvailability },
    Sessions { sessions: Vec<ObservedSession> },
    Users { users: Vec<UserInfo> },
    Unavailable,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ObservationResponseEnvelope {
    pub request_id: RequestId,
    pub sequence: u64,
    pub connection_epoch: u64,
    pub availability: SeatAvailability,
    pub validity: ObservationValidity,
    pub result: ObservationResult,
}
