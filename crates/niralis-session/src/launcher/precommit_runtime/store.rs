use super::types::PreCommitStartupFailure;
use super::*;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

impl Drop for PreCommitRuntimeStore {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN) };
    }
}

include!("store_p2.rs");
include!("store_disposal.rs");
