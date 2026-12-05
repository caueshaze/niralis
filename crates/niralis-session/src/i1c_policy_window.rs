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
        let expected = include_str!("../../../selinux/i1c-offline/candidate.sha256").trim();
        let mut file = File::open("/sys/fs/selinux/policy")?.take(64 * 1024 * 1024 + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.len() > 64 * 1024 * 1024 || format!("{:x}", Sha256::digest(&bytes)) != expected {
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
mod tests {
    use super::*;
    #[test]
    fn change_and_restore_poison_the_entire_window() {
        let mut words = [1u32, 4, 1, 7, 1];
        let mut guard = std::mem::ManuallyDrop::new(EffectivePolicyWindow {
            page: words.as_mut_ptr().cast(),
            initial: Status {
                sequence: 4,
                enforcing: 1,
                policyload: 7,
                deny_unknown: 1,
            },
            failed: false,
            opened: std::time::Instant::now(),
        });
        assert!(guard.check().is_ok());
        words[1] = 8; // permissive then enforcing again, same policy bytes.
        assert!(guard.check().is_err());
        words[1] = 4;
        assert!(guard.check().is_err());
        assert_eq!(words[1], 4);
    }
    #[test]
    fn rejects_odd_unknown_permissive_and_reloaded_snapshots() {
        for words in [
            [1, 5, 1, 7, 1],
            [2, 4, 1, 7, 1],
            [1, 4, 0, 7, 1],
            [1, 4, 1, 8, 1],
            [1, 4, 1, 7, 0],
        ] {
            let mut words = words;
            let mut guard = std::mem::ManuallyDrop::new(EffectivePolicyWindow {
                page: words.as_mut_ptr().cast(),
                initial: Status {
                    sequence: 4,
                    enforcing: 1,
                    policyload: 7,
                    deny_unknown: 1,
                },
                failed: false,
                opened: std::time::Instant::now(),
            });
            assert!(guard.check().is_err());
        }
    }
}
