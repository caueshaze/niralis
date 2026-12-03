//! Private, read-only candidate process. It cannot accept or own admission,
//! lifecycle, recovery, SeatFree or executable capabilities. A successful
//! handshake is not authority and does not open the production profile gate.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use serde::{Deserialize, Serialize};

const VERSION: u32 = 4;
const MAX_PACKET: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttemptBinding {
    pub seat: String,
    pub lifecycle: String,
    pub attempt: u64,
    pub generation: u64,
}
impl AttemptBinding {
    fn valid(&self) -> bool {
        !self.seat.is_empty()
            && self.seat.len() <= 64
            && !self.lifecycle.is_empty()
            && self.lifecycle.len() <= 128
            && self.attempt != 0
            && self.generation != 0
            && self.seat.bytes().chain(self.lifecycle.bytes()).all(|b| b.is_ascii_graphic())
    }
}

/// Stable, non-secret on-disk-safe lifecycle name bound to the entire
/// connection and attempt. Domain separation prevents cross-protocol reuse.
pub fn authority_lifecycle(connection: &str, epoch: u64, request: u64, attempt: u64) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"niralis:i1c:profile-authority:v1\0");
    hash.update((connection.len() as u64).to_be_bytes());
    hash.update(connection.as_bytes());
    hash.update(epoch.to_be_bytes());
    hash.update(request.to_be_bytes());
    hash.update(attempt.to_be_bytes());
    let bytes = hash.finalize();
    let mut name = String::from("i1c-");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(name, "{byte:02x}");
    }
    name
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: u32,
    kind: String,
    binding: AttemptBinding,
    challenge: [u8; 32],
}
fn denied() -> io::Error { io::Error::other("profile supervisor candidate rejected") }
fn enable_credentials(s: &UnixDatagram) -> io::Result<()> {
    let on: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of_val(&on) as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn send(s: &UnixDatagram, frame: &Frame) -> io::Result<()> {
    let bytes = serde_json::to_vec(frame).map_err(|_| denied())?;
    if bytes.len() > MAX_PACKET || s.send(&bytes)? != bytes.len() {
        return Err(denied());
    }
    Ok(())
}
fn receive_optional(s: &UnixDatagram, pid: u32, uid: u32, gid: u32) -> io::Result<Option<Frame>> {
    let mut bytes = [0u8; MAX_PACKET];
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.as_mut_ptr().cast();
    hdr.msg_controllen = std::mem::size_of_val(&control);
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC) };
    if n == 0 { return Ok(None); }
    if n < 0 { return Err(denied()); }
    let mut cred = None;
    let mut invalid = hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&hdr);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let count = (*c).cmsg_len.saturating_sub(header) / std::mem::size_of::<libc::c_int>();
                let fds = libc::CMSG_DATA(c).cast::<libc::c_int>();
                for i in 0..count { libc::close(std::ptr::read_unaligned(fds.add(i))); }
                invalid = true;
            } else if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_CREDENTIALS
                && (*c).cmsg_len == libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize && cred.is_none()
            {
                cred = Some(std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::ucred>()));
            } else {
                invalid = true;
            }
            c = libc::CMSG_NXTHDR(&hdr, c);
        }
    }
    if invalid { return Err(denied()); }
    let c = cred.ok_or_else(denied)?;
    if c.pid <= 0 || c.pid as u32 != pid || c.uid != uid || c.gid != gid { return Err(denied()); }
    serde_json::from_slice(&bytes[..n as usize]).map(Some).map_err(|_| denied())
}
fn receive(s: &UnixDatagram, pid: u32, uid: u32, gid: u32) -> io::Result<Frame> {
    receive_optional(s, pid, uid, gid)?.ok_or_else(denied)
}
fn check(frame: &Frame, kind: &str, binding: &AttemptBinding, challenge: &[u8; 32]) -> io::Result<()> {
    if frame.version != VERSION
        || frame.kind != kind
        || !frame.binding.valid()
        || &frame.binding != binding
        || &frame.challenge != challenge
    {
        return Err(denied());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileReservationOutcome { Reserved, Retained, Unavailable, Indeterminate }
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProfileOperation { Reserve, Query }
pub struct AuthenticatedProfileRequest { binding: AttemptBinding, operation: ProfileOperation }
impl AuthenticatedProfileRequest {
    pub(crate) fn into_parts(self) -> (AttemptBinding, ProfileOperation) { (self.binding, self.operation) }
}
pub struct AuthenticatedProfileCaptureIntentRequest { binding: AttemptBinding }
impl AuthenticatedProfileCaptureIntentRequest {
    pub(crate) fn into_binding(self) -> AttemptBinding { self.binding }
}
#[derive(Debug)]
pub enum ProfileRollbackDisposalProof {
    PreCaptureUntainted { attempt_id: u64 },
    PostIntentNoCapture { proof: crate::NoExecutableCapturedProof },
    InProcessDisposedBeforeTransfer { proof: crate::LocalExecutableDisposalProof },
}
impl ProfileRollbackDisposalProof {
    pub fn pre_capture_untainted(identity: crate::AttemptCancelIdentity) -> Self {
        Self::PreCaptureUntainted { attempt_id: identity.attempt_id }
    }
    pub(crate) fn attempt_id(&self) -> u64 {
        match self {
            Self::PreCaptureUntainted { attempt_id } => *attempt_id,
            Self::PostIntentNoCapture { proof } => proof.identity().attempt_id,
            Self::InProcessDisposedBeforeTransfer { proof } => proof.identity().attempt_id,
        }
    }
}
pub struct AuthenticatedProfileRollbackRequest {
    binding: AttemptBinding,
    proof: ProfileRollbackDisposalProof,
    ticket: Option<niralis_discovery::ProfileCaptureTicket>,
}
impl AuthenticatedProfileRollbackRequest {
    pub(crate) fn into_parts(
        self,
    ) -> (AttemptBinding, ProfileRollbackDisposalProof, Option<niralis_discovery::ProfileCaptureTicket>) {
        (self.binding, self.proof, self.ticket)
    }
}

pub struct Candidate {
    child: Child,
    socket: UnixDatagram,
    binding: AttemptBinding,
    uid: u32,
    gid: u32,
    authority_requested: bool,
    capture_intent_requested: bool,
    rollback_requested: bool,
    pending_challenge: Option<[u8; 32]>,
}
impl Drop for Candidate { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

include!("profile_supervisor_candidate_bootstrap.rs");
include!("profile_supervisor_candidate_child.rs");
