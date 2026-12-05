//! Provenance retained with each SHA-256 digest, separate from its legacy wire representation.
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DigestDomain {
    Profile,
    Executable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Sha256Digest {
    pub bytes: [u8; 32],
    pub domain: DigestDomain,
    pub domain_separated: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CaptureIdentity {
    device: u64,
    inode: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    mount_id: Option<u64>,
}

impl CaptureIdentity {
    pub(super) fn new(metadata: &std::fs::Metadata, mount_id: Option<u64>) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            links: metadata.nlink(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            mount_id,
        }
    }
}

pub(super) struct CapturedFile {
    pub bytes: Vec<u8>,
    pub metadata: std::fs::Metadata,
    pub mount_id: Option<u64>,
    pub lease: Option<super::profile_lease::ReadLease>,
    pub _root_anchor: Option<std::fs::File>,
}

impl CapturedFile {
    pub(super) fn intact_at(&self, path: &std::path::Path) -> bool {
        let path_matches = std::fs::metadata(path).is_ok_and(|metadata| {
            super::profile_security::same_snapshot(&self.metadata, &metadata)
        });
        let descriptor_matches = self.lease.as_ref().is_none_or(|lease| {
            lease.intact()
                && lease.file().metadata().is_ok_and(|metadata| {
                    super::profile_security::same_snapshot(&self.metadata, &metadata)
                })
        });
        path_matches && descriptor_matches
    }
}
