use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use super::catalog_types::{ExecutableIdentity, FileIdentity};

pub(super) fn file_identity(metadata: &std::fs::Metadata) -> FileIdentity {
    let modified_ns = metadata.modified().ok().and_then(|time| {
        time.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
    });
    FileIdentity {
        device: std::os::unix::fs::MetadataExt::dev(metadata),
        inode: std::os::unix::fs::MetadataExt::ino(metadata),
        size: metadata.len(),
        modified_ns,
    }
}

pub(super) fn executable_identity(
    path: &std::path::Path,
    metadata: &std::fs::Metadata,
) -> ExecutableIdentity {
    let modified_ns = metadata.modified().ok().and_then(|time| {
        time.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos())
    });
    ExecutableIdentity {
        device: std::os::unix::fs::MetadataExt::dev(metadata),
        inode: std::os::unix::fs::MetadataExt::ino(metadata),
        size: metadata.len(),
        modified_ns,
        digest: std::fs::read(path)
            .map(|bytes| content_digest(&bytes))
            .unwrap_or([0; 32]),
    }
}

pub(super) fn content_digest(bytes: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    for (index, chunk) in digest.chunks_exact_mut(8).enumerate() {
        let mut hasher = DefaultHasher::new();
        index.hash(&mut hasher);
        bytes.hash(&mut hasher);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    digest
}
