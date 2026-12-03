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
pub struct AttemptBinding { pub seat: String, pub lifecycle: String, pub attempt: u64, pub generation: u64 }
impl AttemptBinding {
    fn valid(&self) -> bool {
        !self.seat.is_empty() && self.seat.len() <= 64 && !self.lifecycle.is_empty() && self.lifecycle.len() <= 128
            && self.attempt != 0 && self.generation != 0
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
    hash.update(epoch.to_be_bytes()); hash.update(request.to_be_bytes()); hash.update(attempt.to_be_bytes());
    let bytes = hash.finalize();
    let mut name = String::from("i1c-");
    for byte in bytes { use std::fmt::Write; let _ = write!(name, "{byte:02x}"); }
    name
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame { version: u32, kind: String, binding: AttemptBinding, challenge: [u8; 32] }
fn denied() -> io::Error { io::Error::other("profile supervisor candidate rejected") }
fn enable_credentials(s: &UnixDatagram) -> io::Result<()> {
    let on: libc::c_int = 1;
    if unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, (&on as *const libc::c_int).cast(), std::mem::size_of_val(&on) as libc::socklen_t) } != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}
fn send(s: &UnixDatagram, frame: &Frame) -> io::Result<()> {
    let bytes = serde_json::to_vec(frame).map_err(|_| denied())?;
    if bytes.len() > MAX_PACKET || s.send(&bytes)? != bytes.len() { return Err(denied()); }
    Ok(())
}
fn receive(s: &UnixDatagram, pid: u32, uid: u32, gid: u32) -> io::Result<Frame> {
    let mut bytes = [0u8; MAX_PACKET];
    // u64 alignment is required by cmsghdr on Linux.
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov; hdr.msg_iovlen = 1;
    hdr.msg_control = control.as_mut_ptr().cast(); hdr.msg_controllen = std::mem::size_of_val(&control);
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 { return Err(denied()); }
    let mut cred = None;
    let mut invalid = hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&hdr);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                // recvmsg installs passed descriptors even on rejection. Close
                // every delivered descriptor before reporting the violation.
                let header = libc::CMSG_LEN(0) as usize;
                let count = (*c).cmsg_len.saturating_sub(header) / std::mem::size_of::<libc::c_int>();
                let fds = libc::CMSG_DATA(c).cast::<libc::c_int>();
                for i in 0..count { libc::close(std::ptr::read_unaligned(fds.add(i))); }
                invalid = true;
            } else if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_CREDENTIALS
                && (*c).cmsg_len == libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize && cred.is_none() {
                cred = Some(std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::ucred>()));
            } else { invalid = true; }
            c = libc::CMSG_NXTHDR(&hdr, c);
        }
    }
    if invalid { return Err(denied()); }
    let c = cred.ok_or_else(denied)?;
    if c.pid <= 0 || c.pid as u32 != pid || c.uid != uid || c.gid != gid { return Err(denied()); }
    serde_json::from_slice(&bytes[..n as usize]).map_err(|_| denied())
}
fn check(frame: &Frame, kind: &str, binding: &AttemptBinding, challenge: &[u8; 32]) -> io::Result<()> {
    if frame.version != VERSION || frame.kind != kind || !frame.binding.valid() || &frame.binding != binding || &frame.challenge != challenge { return Err(denied()); }
    Ok(())
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_validate_frame(version: u32, kind: &str, received: AttemptBinding, expected: &AttemptBinding, challenge: [u8; 32], expected_challenge: &[u8; 32]) -> io::Result<()> {
    check(&Frame { version, kind: kind.to_owned(), binding: received, challenge }, "ready", expected, expected_challenge)
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_wrong_sender_is_rejected() -> io::Result<()> {
    let (receiver, sender) = UnixDatagram::pair()?;
    enable_credentials(&receiver)?;
    let b = AttemptBinding { seat: "seat0".into(), lifecycle: "wrong-peer".into(), attempt: 1, generation: 1 };
    send(&sender, &Frame { version: VERSION, kind: "hello".into(), binding: b, challenge: [0; 32] })?;
    if receive(&receiver, std::process::id() + 1, unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_ok() { return Err(denied()); }
    Ok(())
}

/// Run in an isolated test process so FD-table comparison is not racy with
/// other test threads. A rejected SCM_RIGHTS message must not leak its FD.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_rejects_rights_without_leak() -> io::Result<()> {
    let (receiver, sender) = UnixDatagram::pair()?;
    enable_credentials(&receiver)?;
    let file = std::fs::File::open("/dev/null")?;
    let count_fds = || -> io::Result<usize> { Ok(std::fs::read_dir("/proc/self/fd")?.count()) };
    let before = count_fds()?;
    let mut byte = [42u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0u64; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov; msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() { return Err(denied()); }
        (*c).cmsg_level = libc::SOL_SOCKET; (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), file.as_raw_fd());
        if libc::sendmsg(sender.as_raw_fd(), &msg, 0) != 1 { return Err(denied()); }
    }
    if receive(&receiver, std::process::id(), unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_ok()
        || count_fds()? != before { return Err(denied()); }
    Ok(())
}

/// A single authenticated request from the bound child; cannot be cloned or
/// constructed by callers, and never conveys an executable descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileReservationOutcome { Reserved, Retained, Unavailable, Indeterminate }
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProfileOperation { Reserve, Query }
pub struct AuthenticatedProfileRequest { binding: AttemptBinding, operation: ProfileOperation }
impl AuthenticatedProfileRequest {
    pub(crate) fn into_parts(self) -> (AttemptBinding, ProfileOperation) { (self.binding, self.operation) }
}
pub struct Candidate { child: Child, socket: UnixDatagram, binding: AttemptBinding, uid: u32, gid: u32, authority_requested: bool, authority_challenge: Option<[u8; 32]> }
impl Drop for Candidate { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }
impl Candidate {
    pub fn pid(&self) -> u32 { self.child.id() }
    /// Solicit exactly one operation from this child, bound to the preflight
    /// identity and the transaction. Neither a reply nor this token reserves.
    pub fn request_authority(&mut self) -> io::Result<AuthenticatedProfileRequest> {
        self.authenticated_authority(ProfileOperation::Reserve)
    }
    /// Query the exact durable identity; absence never means a safe release.
    pub fn query_authority(&mut self) -> io::Result<AuthenticatedProfileRequest> {
        self.authenticated_authority(ProfileOperation::Query)
    }
    fn authenticated_authority(&mut self, operation: ProfileOperation) -> io::Result<AuthenticatedProfileRequest> {
        if std::mem::replace(&mut self.authority_requested, true) { return Err(denied()); }
        self.require_alive()?;
        let mut challenge = [0u8; 32];
        if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
        let (kind, reply_kind) = match operation { ProfileOperation::Reserve => ("request-authority", "reserve-request"), ProfileOperation::Query => ("query-authority", "query-request") };
        send(&self.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.socket, self.child.id(), self.uid, self.gid)?;
        check(&reply, reply_kind, &self.binding, &challenge)?;
        self.require_alive()?;
        self.authority_challenge = Some(challenge);
        Ok(AuthenticatedProfileRequest { binding: self.binding.clone(), operation })
    }
    /// Deliver the result to the same child. Failure is indeterminate; the
    /// arbiter retains its seat authority independently of this handshake.
    pub fn complete_authority(&mut self, outcome: ProfileReservationOutcome) -> io::Result<()> {
        let challenge = self.authority_challenge.take().ok_or_else(denied)?;
        self.require_alive()?;
        let kind = match outcome { ProfileReservationOutcome::Reserved => "authority-reserved", ProfileReservationOutcome::Retained => "authority-retained", ProfileReservationOutcome::Unavailable => "authority-unavailable", ProfileReservationOutcome::Indeterminate => "authority-indeterminate" };
        send(&self.socket, &Frame { version: VERSION, kind: kind.into(), binding: self.binding.clone(), challenge })?;
        let reply = receive(&self.socket, self.child.id(), self.uid, self.gid)?;
        check(&reply, "authority-received", &self.binding, &challenge)?;
        self.require_alive()
    }
    /// Request a single durable reservation; an error or lost
    /// response is indeterminate and never releases the seat or ledger.
    pub fn reserve_profile(&mut self, binding: &AttemptBinding) -> io::Result<()> {
        self.require_alive()?;
        let mut challenge = [0u8; 32];
        if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
        send(&self.socket, &Frame { version: VERSION, kind: "reserve".into(), binding: binding.clone(), challenge })?;
        let reply = receive(&self.socket, self.child.id(), self.uid, self.gid)?;
        check(&reply, "reserved", &self.binding, &challenge)?;
        self.require_alive()
    }

    /// The sender detects death/disconnection but never infers cleanup or SeatFree.
    pub fn require_alive(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() { return Err(denied()); }
        Ok(())
    }
    #[cfg(feature = "supervisor-test-fixtures")]
    pub fn reserve_fixture(&mut self, binding: &AttemptBinding) -> io::Result<()> { self.reserve_profile(binding) }
    pub fn disconnect(mut self) { let _ = self.socket.shutdown(std::net::Shutdown::Both); let _ = self.child.kill(); let _ = self.child.wait(); }
    /// Fixture-only: observe the child's bounded exit after channel shutdown.
    pub fn disconnect_and_wait(mut self) -> io::Result<()> {
        self.socket.shutdown(std::net::Shutdown::Both)?;
        let end = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            if self.child.try_wait()?.is_some() { return Ok(()); }
            if std::time::Instant::now() >= end { return Err(denied()); }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

// Kernel-observed credentials: all UID/GID variants must agree, with no
// supplementary groups, retained capabilities or privilege escalation.
fn strict_status_ok(status: &str, uid: u32, gid: u32) -> bool {
    let mut seen = std::collections::BTreeMap::new();
    for line in status.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if ["Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs"].contains(&key)
                && seen.insert(key, value.trim()).is_some() { return false; }
        }
    }
    let ids = |key: &str, expected: u32| seen.get(key).is_some_and(|s| {
        let values: Vec<_> = s.split_whitespace().map(str::parse::<u32>).collect();
        values.len() == 4 && values.iter().all(|v| *v == Ok(expected))
    });
    ids("Uid", uid) && ids("Gid", gid) && seen.get("Groups") == Some(&"")
        && ["CapInh", "CapPrm", "CapEff", "CapAmb"].iter().all(|key| seen.get(key).is_some_and(|v| u64::from_str_radix(v, 16) == Ok(0)))
        && seen.get("NoNewPrivs") == Some(&"1")
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_status_is_separated(status: &str, uid: u32, gid: u32) -> bool { strict_status_ok(status, uid, gid) }

/// The candidate has no mutable commands and is fixture-only. Do not call
/// this after capturing an executable: fork inherits descriptors until the
/// child closes them, before exec. It is not connected to profile admission,
/// and even success cannot authorize transfer or profile ACK.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_fixture(path: &Path, binding: AttemptBinding) -> io::Result<Candidate> {
    spawn(path, binding, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false)
}
/// Only trusted-profile attempts may start this opt-in fixture. Traditional
/// attempts do not examine or execute the supplied path.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_for_profile_fixture(path: Option<&Path>, profile: bool, binding: AttemptBinding) -> io::Result<Option<Candidate>> {
    if !profile { return Ok(None); }
    path.map(|p| spawn_fixture(p, binding)).transpose()
}
/// Strict fixture candidate: distinct DAC identity and effective enforcing
/// SELinux supervisor domain are mandatory. Never grants admission authority.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn spawn_confined_candidate(path: &Path, binding: AttemptBinding, uid: u32, gid: u32) -> io::Result<Candidate> {
    if uid == 0 || gid == 0 || uid == unsafe { libc::geteuid() } || gid == unsafe { libc::getegid() } { return Err(denied()); }
    spawn(path, binding, uid, gid, true)
}

// A supervisor must never be forked while any regular-file descriptor exists
// in the daemon: it might be an executable capability even when CLOEXEC is
// set or its current mode is not executable. This conservative bootstrap
// requires a single thread and blocks catchable signals until fork completes.
struct StartupQuiescence { previous: libc::sigset_t }
impl Drop for StartupQuiescence {
    fn drop(&mut self) { unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut()); } }
}
fn exactly_one_thread() -> io::Result<bool> {
    let mut count = 0usize;
    for entry in std::fs::read_dir("/proc/self/task")? {
        let _ = entry?;
        count = count.checked_add(1).ok_or_else(denied)?;
    }
    Ok(count == 1)
}
fn startup_quiescence() -> io::Result<StartupQuiescence> {
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        if libc::sigfillset(&mut all) != 0 || libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut previous) != 0 { return Err(denied()); }
        let guard = StartupQuiescence { previous };
        if !exactly_one_thread()? { return Err(denied()); }
        for entry in std::fs::read_dir("/proc/self/fd")? {
            let fd: libc::c_int = entry?.file_name().to_str().ok_or_else(denied)?.parse().map_err(|_| denied())?;
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut stat) != 0 { return Err(denied()); }
            if stat.st_mode & libc::S_IFMT == libc::S_IFREG { return Err(denied()); }
        }
        if !exactly_one_thread()? { return Err(denied()); }
        Ok(guard)
    }
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_quiescence_rejects_open_regular_file() -> io::Result<()> {
    let _open = std::fs::File::open("/proc/self/exe")?;
    if startup_quiescence().is_ok() { return Err(denied()); }
    Ok(())
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn fixture_quiescence_rejects_other_threads() -> io::Result<()> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || { let _ = ready_tx.send(()); let _ = stop_rx.recv(); });
    ready_rx.recv().map_err(|_| denied())?;
    let rejected = !exactly_one_thread()? && startup_quiescence().is_err();
    let _ = stop_tx.send(());
    worker.join().map_err(|_| denied())?;
    if rejected { Ok(()) } else { Err(denied()) }
}

/// Strict startup only, before discovery or any executable capture. A failed
/// bootstrap is terminal for this daemon lifetime; no unsafe re-spawn.
pub fn prestart_confined(path: &Path, uid: u32, gid: u32) -> io::Result<UnboundCandidate> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::os::unix::fs::MetadataExt;
    static ATTEMPTED: AtomicBool = AtomicBool::new(false);
    if ATTEMPTED.swap(true, Ordering::SeqCst) { return Err(denied()); }
    if uid == 0 || gid == 0 || uid == unsafe { libc::geteuid() } || gid == unsafe { libc::getegid() } || !path.is_absolute() { return Err(denied()); }
    let mut part = Some(path);
    let mut executable = true;
    while let Some(node) = part {
        let m = std::fs::symlink_metadata(node)?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0
            || (executable && (!m.is_file() || m.mode() & 0o111 == 0))
            || (!executable && !m.is_dir()) { return Err(denied()); }
        executable = false;
        part = node.parent();
    }
    let _quiescence = startup_quiescence()?;
    prestart(path, uid, gid, true, false, None, false)
}

fn require_supervisor_domain(pid: u32) -> io::Result<()> {
    use std::ffi::CStr;
    let lib = unsafe { libloading::Library::new("libselinux.so.1") }.map_err(|_| denied())?;
    unsafe {
        let enabled = lib.get::<unsafe extern "C" fn() -> libc::c_int>(b"is_selinux_enabled\0").map_err(|_| denied())?;
        let enforce = lib.get::<unsafe extern "C" fn() -> libc::c_int>(b"security_getenforce\0").map_err(|_| denied())?;
        let get = lib.get::<unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> libc::c_int>(b"getpidcon\0").map_err(|_| denied())?;
        let free = lib.get::<unsafe extern "C" fn(*mut libc::c_char)>(b"freecon\0").map_err(|_| denied())?;
        if enabled() != 1 || enforce() != 1 { return Err(denied()); }
        let mut raw = std::ptr::null_mut();
        let status = get(pid as libc::pid_t, &mut raw);
        if status != 0 || raw.is_null() {
            if !raw.is_null() { free(raw); }
            return Err(denied());
        }
        let bytes = CStr::from_ptr(raw).to_bytes();
        let good = bytes.len() <= 4096 && std::str::from_utf8(bytes).ok().is_some_and(|label| {
            let f: Vec<_> = label.splitn(4, ':').collect();
            f.len() == 4 && f.iter().all(|x| !x.is_empty()) && f[2] == "niralis_i1c_supervisor_t" && !label.bytes().any(|b| b.is_ascii_control())
        });
        free(raw);
        if !good { return Err(denied()); }
    }
    Ok(())
}

fn prestart(path: &Path, uid: u32, gid: u32, strict: bool, wrong_version: bool, fixture_store: Option<(&Path, &Path)>, lose_reply: bool) -> io::Result<UnboundCandidate> {
    if !path.is_absolute() { return Err(denied()); }
    let (parent, child_socket) = UnixDatagram::pair()?;
    enable_credentials(&parent)?; enable_credentials(&child_socket)?;
    parent.set_read_timeout(Some(Duration::from_secs(3)))?;
    let source = child_socket.as_raw_fd();
    let mut command = Command::new(path);
    command.env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if strict { command.arg("strict"); }
    if let Some((directory, lock)) = fixture_store {
        command.arg("--authority").arg(directory).arg(lock);
        if lose_reply { command.arg("--lose-reply"); }
    } else if lose_reply { return Err(denied()); }
    unsafe { command.pre_exec(move || {
        if strict && (libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0) {
            return Err(io::Error::last_os_error());
        }
        if libc::dup2(source, 3) < 0 { return Err(io::Error::last_os_error()); }
        if libc::fcntl(3, libc::F_SETFD, 0) < 0 { return Err(io::Error::last_os_error()); }
        if libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) != 0 { return Err(io::Error::last_os_error()); }
        Ok(())
    }); }
    let process = command.spawn()?;
    drop(child_socket);
    let mut candidate = UnboundCandidate { child: Some(process), socket: Some(parent), uid, gid, strict };
    // Authenticate the actual child before returning the pre-capture handle.
    // The later binding is a separate phase once an admission attempt exists.
    let binding = bootstrap_binding();
    let mut challenge = [0u8; 32];
    if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
    let child = candidate.child.as_mut().ok_or_else(denied)?;
    let socket = candidate.socket.as_ref().ok_or_else(denied)?;
    send(socket, &Frame { version: if wrong_version { VERSION + 1 } else { VERSION }, kind: "preflight".into(), binding: binding.clone(), challenge })?;
    let response = receive(socket, child.id(), uid, gid)?;
    check(&response, "preflight-ready", &binding, &challenge)?;
    if strict {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))?;
        if status.len() > 65536 || !strict_status_ok(&status, uid, gid) { return Err(denied()); }
        require_supervisor_domain(child.id())?;
    }
    if child.try_wait()?.is_some() { return Err(denied()); }
    Ok(candidate)
}

fn bootstrap_binding() -> AttemptBinding {
    AttemptBinding { seat: "preflight".into(), lifecycle: "preflight".into(), attempt: 1, generation: 1 }
}

pub struct UnboundCandidate { child: Option<Child>, socket: Option<UnixDatagram>, uid: u32, gid: u32, strict: bool }
impl Drop for UnboundCandidate {
    fn drop(&mut self) { if let Some(child) = self.child.as_mut() { let _ = child.kill(); let _ = child.wait(); } }
}
impl UnboundCandidate {
    pub fn pid(&self) -> io::Result<u32> { Ok(self.child.as_ref().ok_or_else(denied)?.id()) }
    /// Bind only after admission exists; this message contains metadata, no FD.
    pub fn bind(mut self, binding: AttemptBinding) -> io::Result<Candidate> {
        if !binding.valid() { return Err(denied()); }
        let process = self.child.as_mut().ok_or_else(denied)?;
        let parent = self.socket.as_ref().ok_or_else(denied)?;
        let uid = self.uid; let gid = self.gid; let strict = self.strict;
        let result = (|| {
        let mut challenge = [0u8; 32];
        if unsafe { libc::getrandom(challenge.as_mut_ptr().cast(), challenge.len(), 0) } != challenge.len() as isize { return Err(denied()); }
        send(parent, &Frame { version: VERSION, kind: "hello".into(), binding: binding.clone(), challenge })?;
        let frame = receive(parent, process.id(), uid, gid)?;
        check(&frame, "ready", &binding, &challenge)?;
        if strict {
            let status = std::fs::read_to_string(format!("/proc/{}/status", process.id()))?;
            if status.len() > 65536 || !strict_status_ok(&status, uid, gid) { return Err(denied()); }
            require_supervisor_domain(process.id())?;
        }
        if process.try_wait()?.is_some() { return Err(denied()); }
        Ok(())
    })();
        result?;
        Ok(Candidate { child: self.child.take().ok_or_else(denied)?, socket: self.socket.take().ok_or_else(denied)?, binding, uid, gid, authority_requested: false, authority_challenge: None })
    }
}

/// Fixture must be started before capture; this API cannot prove the caller's
/// global FD state and is deliberately not connected to production admission.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_fixture(path: &Path) -> io::Result<UnboundCandidate> {
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, false, None, false)
}

/// Exercise a protocol-version mismatch using the actual fixture child.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_wrong_version_fixture(path: &Path) -> io::Result<UnboundCandidate> {
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, true, None, false)
}

#[cfg(feature = "supervisor-test-fixtures")]
fn spawn(path: &Path, binding: AttemptBinding, uid: u32, gid: u32, strict: bool) -> io::Result<Candidate> {
    if !binding.valid() { return Err(denied()); }
    prestart(path, uid, gid, strict, false, None, false)?.bind(binding)
}

/// Fixture only: store paths must be isolated from every real daemon store.
#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_authority_fixture(path: &Path, directory: &Path, lock: &Path) -> io::Result<UnboundCandidate> {
    if !directory.is_absolute() || !lock.is_absolute() { return Err(denied()); }
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, false, Some((directory, lock)), false)
}

#[cfg(feature = "supervisor-test-fixtures")]
pub fn prestart_authority_lost_reply_fixture(path: &Path, directory: &Path, lock: &Path) -> io::Result<UnboundCandidate> {
    if !directory.is_absolute() || !lock.is_absolute() { return Err(denied()); }
    prestart(path, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, false, false, Some((directory, lock)), true)
}

/// Entrypoint for the fixture subprocess. The inherited socket is the only
/// non-stdio descriptor; only preflight then one binding hello are accepted.
pub fn run_profile_supervisor_child() -> io::Result<()> { run_child(true) }

#[cfg(feature = "supervisor-test-fixtures")]
pub fn run_fixture_child() -> io::Result<()> {
    run_child(std::env::args().nth(1).as_deref() == Some("strict"))
}

fn run_child(strict: bool) -> io::Result<()> {
    let socket = unsafe { UnixDatagram::from_raw_fd(3) };
    if strict {
        // The parent blocked signals across fork. Restore ordinary delivery in
        // this separate process after exec, before arming parent-death handling.
        let mut empty: libc::sigset_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigemptyset(&mut empty) } != 0
            || unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) } != 0 { return Err(denied()); }
        let mut ruid = 0; let mut euid = 0; let mut suid = 0;
        let mut rgid = 0; let mut egid = 0; let mut sgid = 0;
        if unsafe { libc::getresuid(&mut ruid, &mut euid, &mut suid) } != 0
            || unsafe { libc::getresgid(&mut rgid, &mut egid, &mut sgid) } != 0
            || ruid == 0 || ruid != euid || euid != suid || rgid != egid || egid != sgid
            || unsafe { libc::getgroups(0, std::ptr::null_mut()) } != 0 { return Err(denied()); }
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 { return Err(denied()); }
    }
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    for fd in 4..1024 { if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 { return Err(denied()); } }
    let parent = unsafe { libc::getppid() };
    if parent <= 1 { return Err(denied()); }
    if strict && (unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) } != 0
        || unsafe { libc::getppid() } != parent) { return Err(denied()); }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut peer as *mut libc::ucred).cast(), &mut len) } != 0
        || len as usize != std::mem::size_of::<libc::ucred>() || peer.pid != parent { return Err(denied()); }
    let preflight = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if preflight.version != VERSION || preflight.kind != "preflight" || preflight.binding != bootstrap_binding() { return Err(denied()); }
    send(&socket, &Frame { version: VERSION, kind: "preflight-ready".into(), binding: preflight.binding, challenge: preflight.challenge })?;
    if strict { socket.set_read_timeout(None)?; }
    let hello = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if hello.version != VERSION || hello.kind != "hello" || !hello.binding.valid() { return Err(denied()); }
    send(&socket, &Frame { version: VERSION, kind: "ready".into(), binding: hello.binding.clone(), challenge: hello.challenge })?;
    // Directly writing the shared store does not acquire the SeatRegistry's
    // non-clonable admission lease. Never make the strict child a second
    // authority, even if deployment permissions were accidentally broadened.
    // The isolated fixture remains useful for persistence and IPC tests only.
    #[cfg(feature = "supervisor-test-fixtures")]
    if !strict && std::env::args().nth(1).as_deref() == Some("--authority") {
        let directory = std::env::args_os().nth(2).ok_or_else(denied)?;
        let lock = std::env::args_os().nth(3).ok_or_else(denied)?;
        let extra = std::env::args().nth(4);
        if extra.as_deref().is_some_and(|x| x != "--lose-reply") || std::env::args_os().nth(5).is_some() { return Err(denied()); }
        let mut store = crate::launcher::ProfilePreCommitRuntimeStore::open(directory, lock)?;
        let request = receive(&socket, parent as u32, peer.uid, peer.gid)?;
        check(&request, "reserve", &hello.binding, &request.challenge)?;
        store.reserve_capability_exclusive(&hello.binding.lifecycle, hello.binding.attempt, &hello.binding.seat, hello.binding.generation)?;
        if extra.as_deref() == Some("--lose-reply") { return Err(denied()); }
        send(&socket, &Frame { version: VERSION, kind: "reserved".into(), binding: hello.binding, challenge: request.challenge })?;
        let mut byte = [0u8; 1];
        let _ = socket.recv(&mut byte);
        return Ok(());
    }
    // This child may request, but cannot execute, a transaction. Only the
    // daemon's existing arbiter is permitted to change seat or ledger state.
    let request = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    let reply_kind = match request.kind.as_str() { "request-authority" => "reserve-request", "query-authority" => "query-request", _ => return Err(denied()) };
    check(&request, &request.kind, &hello.binding, &request.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: reply_kind.into(), binding: hello.binding.clone(), challenge: request.challenge })?;
    let result = receive(&socket, parent as u32, peer.uid, peer.gid)?;
    if !matches!(result.kind.as_str(), "authority-reserved" | "authority-retained" | "authority-unavailable" | "authority-indeterminate") { return Err(denied()); }
    check(&result, &result.kind, &hello.binding, &request.challenge)?;
    send(&socket, &Frame { version: VERSION, kind: "authority-received".into(), binding: hello.binding, challenge: request.challenge })?;
    let mut byte = [0u8; 1];
    let _ = socket.recv(&mut byte);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> AttemptBinding { AttemptBinding { seat: "seat0".into(), lifecycle: "test".into(), attempt: 7, generation: 2 } }
    #[test]
    fn bad_version_kind_attempt_and_challenge_are_rejected() {
        let b = binding(); let challenge = [7; 32];
        let mut f = Frame { version: VERSION, kind: "ready".into(), binding: b.clone(), challenge };
        assert!(check(&f, "ready", &b, &challenge).is_ok());
        f.version += 1; assert!(check(&f, "ready", &b, &challenge).is_err()); f.version = VERSION;
        f.kind = "mutate".into(); assert!(check(&f, "ready", &b, &challenge).is_err()); f.kind = "ready".into();
        f.binding.attempt += 1; assert!(check(&f, "ready", &b, &challenge).is_err()); f.binding = b.clone();
        f.challenge[0] ^= 1; assert!(check(&f, "ready", &b, &challenge).is_err());
    }
    #[test]
    fn wrong_kernel_credentials_are_rejected() {
        let (a,b) = UnixDatagram::pair().unwrap(); enable_credentials(&a).unwrap();
        send(&b, &Frame { version: VERSION, kind: "hello".into(), binding: binding(), challenge: [1;32] }).unwrap();
        assert!(receive(&a, std::process::id() + 1, unsafe { libc::geteuid() }, unsafe { libc::getegid() }).is_err());
    }
}
