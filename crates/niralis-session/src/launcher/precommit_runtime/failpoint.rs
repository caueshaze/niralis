use super::*;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct PreCommitFailpointTarget {
    pub(crate) seat: String,
    pub(crate) expected_seat_generation: u64,
    pub(crate) expected_admission_attempt_id: u64,
    pub(crate) expected_lifecycle_id: Option<String>,
    pub(crate) target_stage: &'static str,
    pub(crate) target_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedTransactionIdentity {
    transaction_id: String,
    lifecycle_id: String,
    admission_attempt_id: u64,
    seat: String,
    seat_generation: u64,
    boot_id: String,
    worker_pid: Option<u32>,
    worker_starttime: Option<u64>,
    worker_executable: Option<(u64, u64)>,
    channel_worker_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreCommitFailpointDisposition {
    InjectEio,
    Proceed,
}

#[derive(Debug, Clone)]
pub(crate) struct PreCommitFailpointHit {
    pub(crate) record: PreCommitRuntimeRecord,
    pub(crate) record_path: PathBuf,
}

pub(crate) struct PreCommitFailpointController {
    hit_rx: mpsc::Receiver<PreCommitFailpointHit>,
    release_tx: mpsc::Sender<PreCommitFailpointDisposition>,
}

impl PreCommitFailpointController {
    pub(crate) fn wait_hit(
        &self,
        timeout: Duration,
    ) -> Result<PreCommitFailpointHit, mpsc::RecvTimeoutError> {
        self.hit_rx.recv_timeout(timeout)
    }

    pub(crate) fn decide(
        self,
        disposition: PreCommitFailpointDisposition,
    ) -> Result<(), mpsc::SendError<PreCommitFailpointDisposition>> {
        self.release_tx.send(disposition)
    }
}

#[derive(Debug)]
pub(super) struct PreCommitPersistenceFailpoint {
    target: PreCommitFailpointTarget,
    pinned: Option<PinnedTransactionIdentity>,
    hit_tx: mpsc::Sender<PreCommitFailpointHit>,
    release_rx: mpsc::Receiver<PreCommitFailpointDisposition>,
    wait_timeout: Duration,
}

impl PinnedTransactionIdentity {
    fn from_reserved(record: &PreCommitRuntimeRecord) -> Self {
        Self {
            transaction_id: record.transaction_id.clone(),
            lifecycle_id: record.lifecycle_id.clone(),
            admission_attempt_id: record.admission_attempt_id,
            seat: record.seat.clone(),
            seat_generation: record.seat_generation,
            boot_id: record.boot_id.clone(),
            worker_pid: None,
            worker_starttime: None,
            worker_executable: None,
            channel_worker_id: None,
        }
    }

    fn matches_immutable(&self, record: &PreCommitRuntimeRecord) -> bool {
        record.transaction_id == self.transaction_id
            && record.lifecycle_id == self.lifecycle_id
            && record.admission_attempt_id == self.admission_attempt_id
            && record.seat == self.seat
            && record.seat_generation == self.seat_generation
            && record.boot_id == self.boot_id
    }

    fn matches_all_ten(&self, record: &PreCommitRuntimeRecord) -> bool {
        self.matches_immutable(record)
            && self.worker_pid.is_some()
            && self.worker_starttime.is_some()
            && self.worker_executable.is_some()
            && self.channel_worker_id.is_some()
            && record.worker_pid == self.worker_pid
            && record.worker_starttime == self.worker_starttime
            && record.worker_executable == self.worker_executable
            && record.channel_worker_id == self.channel_worker_id
    }
}

impl PreCommitRuntimeStore {
    pub(crate) fn arm_persistence_failpoint_for_test(
        &mut self,
        target: PreCommitFailpointTarget,
        wait_timeout: Duration,
    ) -> PreCommitFailpointController {
        let (hit_tx, hit_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        self.failpoint = Some(PreCommitPersistenceFailpoint {
            target,
            pinned: None,
            hit_tx,
            release_rx,
            wait_timeout,
        });
        PreCommitFailpointController { hit_rx, release_tx }
    }

    pub(super) fn evaluate_persistence_failpoint(
        &mut self,
        record: &PreCommitRuntimeRecord,
    ) -> io::Result<()> {
        let Some(fp) = self.failpoint.as_mut() else {
            return Ok(());
        };
        let Some(pinned) = fp.pinned.as_mut() else {
            let matches_target = record.stage == "reserved"
                && record.sequence == 0
                && record.seat == fp.target.seat
                && record.seat_generation == fp.target.expected_seat_generation
                && record.admission_attempt_id == fp.target.expected_admission_attempt_id
                && fp
                    .target
                    .expected_lifecycle_id
                    .as_deref()
                    .is_none_or(|id| id == record.lifecycle_id);
            if matches_target {
                fp.pinned = Some(PinnedTransactionIdentity::from_reserved(record));
            }
            return Ok(());
        };
        if !pinned.matches_immutable(record) {
            return Ok(());
        }
        if record.stage == "worker_attached" && record.sequence == 1 {
            if record.worker_pid.is_some_and(|pid| pid > 0)
                && record.worker_starttime.is_some()
                && record.worker_executable.is_some()
                && record.channel_worker_id.as_deref() == Some(pinned.lifecycle_id.as_str())
            {
                pinned.worker_pid = record.worker_pid;
                pinned.worker_starttime = record.worker_starttime;
                pinned.worker_executable = record.worker_executable;
                pinned.channel_worker_id = record.channel_worker_id.clone();
            }
            return Ok(());
        }
        if record.stage == fp.target.target_stage && record.sequence == fp.target.target_sequence {
            if !pinned.matches_all_ten(record) {
                return Ok(());
            }
            let fp = self.failpoint.take().expect("armed failpoint");
            let record_path = self.record_path(&record.lifecycle_id)?;
            let _ = fp.hit_tx.send(PreCommitFailpointHit {
                record: record.clone(),
                record_path,
            });
            return match fp.release_rx.recv_timeout(fp.wait_timeout) {
                Ok(PreCommitFailpointDisposition::InjectEio) => {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                }
                Ok(PreCommitFailpointDisposition::Proceed) => Ok(()),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "precommit failpoint controller timed out or disconnected",
                )),
            };
        }
        if pinned.worker_pid.is_some() && !pinned.matches_all_ten(record) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pinned worker identity diverged before target stage",
            ));
        }
        Ok(())
    }
}
