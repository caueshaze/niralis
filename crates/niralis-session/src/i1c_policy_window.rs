//! Effective-policy continuity. Offline consistency never constructs this token.
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::sync::atomic::{fence, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Status {
    sequence: u32,
    enforcing: u32,
    policyload: u32,
    deny_unknown: u32,
}

/// Pins the kernel status mapping for the entire capture/transfer/disposal window.
/// A changed sequence poisons the window even when policy/enforcing are restored.
/// Root/policy administration remains the approved trust authority.
pub struct EffectivePolicyWindow {
    page: *mut libc::c_void,
    initial: Status,
    failed: bool,
    opened: std::time::Instant,
}

impl EffectivePolicyWindow {
    pub fn open() -> io::Result<Self> {
        let status = File::open("/sys/fs/selinux/status")?;
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(status.as_raw_fd(), &mut fs) } != 0
            || fs.f_type as u32 != 0xf97c_ff8c
        {
            return Err(rejected());
        }
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_SHARED,
                status.as_raw_fd(),
                0,
            )
        };
        if page == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mut guard = Self {
            page,
            initial: Status {
                sequence: 0,
                enforcing: 0,
                policyload: 0,
                deny_unknown: 0,
            },
            failed: false,
            opened: std::time::Instant::now(),
        };
        guard.initial = guard.snapshot()?;
        // Pin the complete linked artifact, not four selected AV decisions.
        // This candidate hash must be regenerated/reviewed on every base change.
        //
        // The kernel readback at /sys/fs/selinux/policy is a re-serialization
        // of the loaded policydb (policydb_to_image), not the file bytes:
        // entry order follows kernel hashtab iteration and boolean slots
        // carry current values. Byte-equality with the linked file is
        // therefore unattainable in general (operational validation
        // 2026-12-10: identical length/headers, rule sets identical under
        // sediff, bytes permuted throughout). The binding is instead:
        // the installed file load_policy loads must hash to the reviewed
        // digest, and the kernel image header (version/config/counts)
        // must match that file's header exactly. Root/policy
        // administration remains the approved trust authority for the
        // initial load; the status sequence below pins continuity for
        // the whole window.
        let expected = include_str!("../../../selinux/i1c-offline/candidate.sha256").trim();
        let mut file = File::open("/sys/fs/selinux/policy")?.take(64 * 1024 * 1024 + 1);
        let mut kernel_bytes = Vec::new();
        file.read_to_end(&mut kernel_bytes)?;
        let kernel_header = parse_policy_image_header(&kernel_bytes).ok_or_else(rejected)?;
        let installed_path = installed_policy_path(kernel_header.version);
        let mut installed = File::open(&installed_path)
            .map_err(|_| rejected())?
            .take(64 * 1024 * 1024 + 1);
        let mut file_bytes = Vec::new();
        installed
            .read_to_end(&mut file_bytes)
            .map_err(|_| rejected())?;
        if !verify_effective_binding(&kernel_bytes, &file_bytes, expected) {
            return Err(rejected());
        }
        guard.check()?;
        Ok(guard)
    }

    fn snapshot(&self) -> io::Result<Status> {
        // Kernel seqlock protocol: reject unstable/unknown snapshots instead of
        // retrying indefinitely. Only reads of the mapped UAPI words are made.
        let word = |index| unsafe { std::ptr::read_volatile(self.page.cast::<u32>().add(index)) };
        let sequence = word(1);
        fence(Ordering::Acquire);
        let version = word(0);
        let value = Status {
            sequence,
            enforcing: word(2),
            policyload: word(3),
            deny_unknown: word(4),
        };
        fence(Ordering::Acquire);
        if version != 1
            || sequence & 1 != 0
            || word(1) != sequence
            || value.enforcing != 1
            || value.deny_unknown != 1
        {
            return Err(rejected());
        }
        Ok(value)
    }

    pub fn check(&mut self) -> io::Result<()> {
        match self.snapshot() {
            Ok(current)
                if !self.failed
                    && current == self.initial
                    && self.opened.elapsed() < std::time::Duration::from_secs(30) => {}
            _ => {
                self.failed = true;
                return Err(rejected());
            }
        }
        Ok(())
    }
}

impl Drop for EffectivePolicyWindow {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.page, 4096);
        }
    }
}

include!("i1c_policy_binding.rs");

fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "I1.C policy continuity unavailable",
    )
}

#[cfg(feature = "supervisor-test-fixtures")]
impl EffectivePolicyWindow {
    /// Synthetic status page only: implementation tests, never MAC evidence.
    pub(crate) fn fixture() -> Self {
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        for (i, v) in [1u32, 4, 1, 7, 1].into_iter().enumerate() {
            unsafe {
                std::ptr::write_volatile(page.cast::<u32>().add(i), v);
            }
        }
        Self {
            page,
            initial: Status {
                sequence: 4,
                enforcing: 1,
                policyload: 7,
                deny_unknown: 1,
            },
            failed: false,
            opened: std::time::Instant::now(),
        }
    }
    #[cfg(test)]
    pub(crate) fn fixture_policy_changed(&mut self) {
        unsafe {
            std::ptr::write_volatile(self.page.cast::<u32>().add(1), 6);
        }
    }
}

#[cfg(test)]
#[path = "i1c_policy_window_tests.rs"]
mod tests;
