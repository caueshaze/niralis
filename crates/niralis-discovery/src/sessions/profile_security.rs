//! Linux mount and POSIX access-ACL inspection for RootOwned captures.
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use crate::DiscoveryError;

fn failure() -> DiscoveryError {
    DiscoveryError::SessionSelectionChanged
}

#[repr(C)]
struct MountRequest {
    size: u32,
    fd: u32,
    id: u64,
    mask: u64,
}

const STATMOUNT: libc::c_long = 457;
const MNT_BASIC: u64 = 0x2;
const MNT_IDMAP: u64 = 0x0010_0000;
const BY_FD: libc::c_uint = 1;

fn diagnostic(event: &str, result: libc::c_long, buffer: &[u64; 512]) {
    if std::env::var_os("NIRALIS_I1A_DIAGNOSTICS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        eprintln!(
            "niralis_i1a_mount_diagnostic={event} result={result} mask={:#x} mount_id={} attributes={:#x}",
            buffer[1], buffer[5], buffer[8]
        );
    }
}

#[derive(Clone, Copy)]
pub(super) struct Mount {
    pub id: u64,
    pub noexec: bool,
}

/// The root UID in a user namespace is not necessarily host root.
pub(super) fn initial_uid_mapping() -> Result<(), DiscoveryError> {
    let mapping = std::fs::read_to_string("/proc/self/uid_map").map_err(|_| failure())?;
    let numbers = mapping
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| failure())?;
    if numbers.as_slice() != [0, 0, u32::MAX as u64] {
        return Err(failure());
    }
    let mapping = std::fs::read_to_string("/proc/self/gid_map").map_err(|_| failure())?;
    let numbers = mapping
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| failure())?;
    if numbers.as_slice() != [0, 0, u32::MAX as u64] {
        return Err(failure());
    }
    Ok(())
}

/// Return the kernel's unique mount identity, rejecting unknown/idmapped mounts.
pub(super) fn mount_id(file: &File) -> Result<Mount, DiscoveryError> {
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 {
        return Err(failure());
    }
    // Leases are local-kernel exclusion; a remote or userspace filesystem
    // cannot inherit that guarantee without a separate authority protocol.
    if ![
        0xef53u64, 0x58465342, 0x9123683e, 0x01021994, 0x73717368, 0xe0f5e1e2,
    ]
    .contains(&(fs.f_type as u32 as u64))
    {
        return Err(failure());
    }
    let mut buffer = [0u64; 512];
    let mut request = MountRequest {
        size: std::mem::size_of::<MountRequest>() as u32,
        fd: file.as_raw_fd() as u32,
        id: 0,
        mask: MNT_BASIC,
    };
    let mut result = unsafe {
        libc::syscall(
            STATMOUNT,
            &request,
            buffer.as_mut_ptr(),
            std::mem::size_of_val(&buffer),
            BY_FD,
        )
    };
    diagnostic("statmount_by_fd", result, &buffer);
    if result != 0 {
        // STATMOUNT_BY_FD was added after statmount itself.  Older kernels
        // can use the unique mount ID returned by statx instead.
        let mut stat: libc::statx = unsafe { std::mem::zeroed() };
        let status = unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                0x4000, // STATX_MNT_ID_UNIQUE
                &mut stat,
            )
        };
        if status != 0 || stat.stx_mask & 0x4000 == 0 || stat.stx_mnt_id == 0 {
            return Err(failure());
        }
        request.fd = 0;
        request.id = stat.stx_mnt_id;
        buffer.fill(0);
        result = unsafe {
            libc::syscall(
                STATMOUNT,
                &request,
                buffer.as_mut_ptr(),
                std::mem::size_of_val(&buffer),
                0u32,
            )
        };
        diagnostic("statmount_by_id", result, &buffer);
        if result == 0 && buffer[5] != stat.stx_mnt_id {
            return Err(failure());
        }
    }
    if result != 0 {
        return Err(failure());
    }
    parse_mount(&buffer)
}

fn parse_mount(buffer: &[u64; 512]) -> Result<Mount, DiscoveryError> {
    if buffer[8] & MNT_IDMAP != 0 {
        diagnostic("decision=reject reason=MNT_IDMAP", 0, buffer);
        return Err(failure());
    }
    if (buffer[0] as u32) < 72 || buffer[1] & MNT_BASIC == 0 {
        return Err(failure());
    }
    let id = buffer[5];
    if id == 0 {
        return Err(failure());
    }
    Ok(Mount {
        id,
        noexec: buffer[8] & 0x8 != 0,
    })
}

/// Check the effective access ACL. Unknown ACL encodings and unsupported
/// filesystems are errors, not an assertion that no ACL exists.
pub(super) fn acl_no_untrusted_write(file: &File) -> Result<(), DiscoveryError> {
    let name = b"system.posix_acl_access\0";
    let mut bytes = [0u8; 4096];
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            name.as_ptr().cast(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size < 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        return if err == Some(libc::ENODATA) {
            Ok(())
        } else {
            Err(failure())
        };
    }
    validate_acl(&bytes[..size as usize])
}

fn validate_acl(bytes: &[u8]) -> Result<(), DiscoveryError> {
    if bytes.len() < 4 || !(bytes.len() - 4).is_multiple_of(8) || bytes[..4] != 2u32.to_le_bytes() {
        return Err(failure());
    }
    let mut mask = None;
    let mut group_entries = Vec::new();
    let mut user_obj = false;
    let mut group_obj = false;
    let mut other = false;
    let mut named = false;
    for entry in bytes[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([entry[0], entry[1]]);
        let perm = u16::from_le_bytes([entry[2], entry[3]]);
        let id = u32::from_le_bytes(entry[4..8].try_into().map_err(|_| failure())?);
        if perm & !7 != 0 {
            return Err(failure());
        }
        match tag {
            0x01 if !user_obj && id == u32::MAX => user_obj = true,
            0x04 if !group_obj && id == u32::MAX => {
                group_obj = true;
                group_entries.push(perm);
            }
            0x20 if !other && id == u32::MAX => {
                other = true;
                if perm & 2 != 0 {
                    return Err(failure());
                }
            }
            0x10 if mask.is_none() && id == u32::MAX => mask = Some(perm),
            0x02 | 0x08 if id != u32::MAX => {
                named = true;
                group_entries.push(perm);
            }
            _ => return Err(failure()),
        }
    }
    if !user_obj
        || !group_obj
        || !other
        || (named && mask.is_none())
        || group_entries.iter().any(|p| p & mask.unwrap_or(7) & 2 != 0)
    {
        return Err(failure());
    }
    Ok(())
}

pub(super) fn metadata_trusted(metadata: &std::fs::Metadata, uid: u32, directory: bool) -> bool {
    metadata.uid() == uid
        && metadata.mode() & 0o022 == 0
        && if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        }
}

pub(super) fn same_snapshot(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.size() == b.size()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.nlink() == b.nlink()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

#[cfg(test)]
#[path = "profile_security_tests.rs"]
mod tests;
