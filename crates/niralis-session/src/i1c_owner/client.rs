use crate::i1c_policy_window::EffectivePolicyWindow;
use niralis_discovery::sessions::OwnerRecaptureRequest;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// The launching process never owns the executable or either socket endpoint.
/// No Clone, raw-FD access, or serialization of this ownership handle is exposed.
pub struct OwnedCapture {
    child: Child,
    output: ChildStdout,
    policy: EffectivePolicyWindow,
    ready: Ready,
    probe: Option<(u32, OwnedFd)>,
    selection: Option<niralis_discovery::PreparedSessionLaunch>,
    attempt: Option<crate::AttemptCancelIdentity>,
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    fixture_binary: Option<std::path::PathBuf>,
    #[cfg(any(test, feature = "supervisor-test-fixtures"))]
    fixture_probe_binary: Option<std::path::PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    version: u32,
    owner_pid: u32,
    address: String,
    binding: [u8; 32],
    verity_measure: [u8; 32],
}

impl OwnedCapture {
    pub fn spawn(
        executable: &Path,
        prepared: niralis_discovery::PreparedSessionLaunch,
        binding: [u8; 32],
    ) -> io::Result<Self> {
        if !executable.is_absolute() || binding == [0; 32] {
            return Err(rejected());
        }
        crate::profile_supervisor_candidate::require_root_owned_program(executable)?;
        let policy = EffectivePolicyWindow::open()?;
        let child = Command::new(executable)
            .arg(std::process::id().to_string())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        Self::spawn_and_handshake(
            child,
            prepared,
            binding,
            policy,
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            None,
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            None,
        )
    }

    fn spawn_and_handshake(
        mut child: Child,
        prepared: niralis_discovery::PreparedSessionLaunch,
        binding: [u8; 32],
        policy: EffectivePolicyWindow,
        #[cfg(any(test, feature = "supervisor-test-fixtures"))] fixture_binary: Option<
            std::path::PathBuf,
        >,
        #[cfg(any(test, feature = "supervisor-test-fixtures"))] fixture_probe_binary: Option<
            std::path::PathBuf,
        >,
    ) -> io::Result<Self> {
        let capture = prepared
            .owner_recapture_request()
            .map_err(io::Error::other)?;
        let permit = prepared.lock_active_authority().map_err(io::Error::other)?;
        let output = child.stdout.take().ok_or_else(rejected)?;
        let mut owner = Self {
            child,
            output,
            policy,
            ready: Ready {
                version: 0,
                owner_pid: 0,
                address: String::new(),
                binding,
                verity_measure: [0; 32],
            },
            probe: None,
            selection: None,
            attempt: None,
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            fixture_binary,
            #[cfg(any(test, feature = "supervisor-test-fixtures"))]
            fixture_probe_binary,
        };
        #[derive(Serialize)]
        struct Capture {
            version: u32,
            binding: [u8; 32],
            capture: OwnerRecaptureRequest,
        }
        owner.send(&Capture {
            version: 1,
            binding,
            capture,
        })?;
        let ready: Ready = owner.receive()?;
        if ready.version != 1
            || ready.owner_pid != owner.child.id()
            || ready.binding != binding
            || ready.verity_measure == [0; 32]
            || !ready.address.starts_with("niralis-i1c-")
            || ready.address.len() != "niralis-i1c-".len() + 64
            || !ready.address["niralis-i1c-".len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || owner.child.try_wait()?.is_some()
        {
            return Err(rejected());
        }
        owner.require_label(owner.child.id(), "niralis_i1c_owner_t")?;
        if owner.child.try_wait()?.is_some() {
            return Err(rejected());
        }
        owner.policy.check()?;
        owner.ready = ready;
        drop(permit);
        owner.selection = Some(prepared);
        Ok(owner)
    }

    fn require_label(&self, pid: u32, expected: &str) -> io::Result<()> {
        #[cfg(any(test, feature = "supervisor-test-fixtures"))]
        if let Some(binary) = &self.fixture_binary {
            match std::fs::read_link(format!("/proc/{pid}/exe")) {
                Ok(exe) if exe == *binary => return Ok(()),
                Ok(_) => return Err(rejected()),
                // Non-dumpable owner processes deny /proc/pid/exe to non-root
                // callers; our own spawned child identity was already pinned.
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && pid == self.child.id() => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        require_label(pid, expected)
    }

    pub(crate) fn has_started_transfer(&self) -> bool {
        self.probe.is_some()
    }

    pub fn rendezvous(&self, attempt_id: u64) -> crate::ProbeRendezvous {
        crate::ProbeRendezvous {
            version: 1,
            address: self.ready.address.clone(),
            binding: self.ready.binding,
            launcher_pid: self.child.id(),
            attempt_id,
        }
    }
    pub(crate) fn binding(&self) -> [u8; 32] {
        self.ready.binding
    }
    pub fn verity_digest(&self) -> [u8; 32] {
        self.ready.verity_measure
    }

    fn send(&mut self, value: &impl Serialize) -> io::Result<()> {
        self.policy.check()?;
        let mut bytes = serde_json::to_vec(value)?;
        if bytes.len() >= 16384 {
            return Err(rejected());
        }
        bytes.push(b'\n');
        let input = self.child.stdin.as_ref().ok_or_else(rejected)?;
        let flags = unsafe { libc::fcntl(input.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(input.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(rejected());
        }
        self.child
            .stdin
            .as_mut()
            .ok_or_else(rejected)?
            .write_all(&bytes)
    }

    fn receive<T: serde::de::DeserializeOwned>(&mut self) -> io::Result<T> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut bytes = Vec::new();
        loop {
            self.policy.check()?;
            if Instant::now() >= deadline {
                return Err(rejected());
            }
            let mut poll = libc::pollfd {
                fd: self.output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut poll, 1, 50) };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            if result == 0 {
                continue;
            }
            let mut byte = [0u8; 1];
            if self.output.read(&mut byte)? != 1 {
                return Err(rejected());
            }
            if byte[0] == b'\n' {
                return serde_json::from_slice(&bytes).map_err(io::Error::other);
            }
            if bytes.len() == 4096 {
                return Err(rejected());
            }
            bytes.push(byte[0]);
        }
    }
}

fn require_label(pid: u32, expected: &str) -> io::Result<()> {
    let context = std::fs::read_to_string(format!("/proc/{pid}/attr/current"))?;
    if context.trim_end_matches(['\0', '\n']).split(':').nth(2) != Some(expected) {
        return Err(rejected());
    }
    Ok(())
}
fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "owner boundary unavailable",
    )
}

include!("client_transfer.rs");

#[cfg(feature = "supervisor-test-fixtures")]
include!("client_fixture.rs");
