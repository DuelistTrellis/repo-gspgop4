//! VMM snapshot manager + soft-restart — Masterplan v8.0 §"Стабильность Ring-1"
//! (the PDF's critical list), host-testable model.
//!
//! A guest BSOD is the main threat to a long analysis run. Instead of losing
//! everything, the VMM periodically checkpoints guest state; when the guest
//! crashes, it performs a **soft restart** — rolling back to the last good
//! checkpoint and resuming — so the analysis continues from where it was rather
//! than from zero.
//!
//! This models the bounded checkpoint ring and the rollback policy. The real
//! implementation snapshots EPT/guest registers in `ring_minus1`.

use std::collections::VecDeque;

/// A coarse guest checkpoint (enough to model rollback semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestState {
    /// Guest instruction pointer at checkpoint time.
    pub rip: u64,
    /// A content hash standing in for the memory/register image.
    pub image_hash: u64,
    /// Monotonic analysis tick at which this checkpoint was taken.
    pub tick: u64,
}

/// Bounded checkpoint store with soft-restart-on-crash.
#[derive(Debug)]
pub struct SnapshotManager {
    cap: usize,
    ckpts: VecDeque<GuestState>,
    restarts: u64,
    fatal: u64,
}

impl SnapshotManager {
    pub fn new(cap: usize) -> Self {
        assert!(cap > 0, "snapshot capacity must be > 0");
        SnapshotManager { cap, ckpts: VecDeque::with_capacity(cap), restarts: 0, fatal: 0 }
    }

    /// Record a checkpoint (oldest dropped past capacity).
    pub fn checkpoint(&mut self, state: GuestState) {
        if self.ckpts.len() == self.cap {
            self.ckpts.pop_front();
        }
        self.ckpts.push_back(state);
    }

    /// The most recent good checkpoint, if any.
    pub fn latest(&self) -> Option<&GuestState> {
        self.ckpts.back()
    }

    /// Guest crashed: roll back to the last checkpoint and resume. Returns the
    /// state to resume from, or `None` if there is nothing to roll back to (a
    /// genuinely fatal, unrecoverable crash).
    pub fn on_crash(&mut self) -> Option<GuestState> {
        match self.ckpts.back().cloned() {
            Some(s) => {
                self.restarts += 1;
                Some(s)
            }
            None => {
                self.fatal += 1;
                None
            }
        }
    }

    /// Number of successful soft restarts performed.
    pub fn restarts(&self) -> u64 {
        self.restarts
    }

    /// Crashes that could not be recovered (no checkpoint existed).
    pub fn fatal(&self) -> u64 {
        self.fatal
    }

    pub fn depth(&self) -> usize {
        self.ckpts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(rip: u64, tick: u64) -> GuestState {
        GuestState { rip, image_hash: rip ^ 0xDEAD, tick }
    }

    #[test]
    fn soft_restart_resumes_from_last_checkpoint() {
        let mut m = SnapshotManager::new(4);
        m.checkpoint(st(0x1000, 1));
        m.checkpoint(st(0x2000, 2));
        let resume = m.on_crash().expect("should recover");
        assert_eq!(resume.rip, 0x2000);
        assert_eq!(m.restarts(), 1);
        assert_eq!(m.fatal(), 0);
    }

    #[test]
    fn crash_with_no_checkpoint_is_fatal() {
        let mut m = SnapshotManager::new(2);
        assert!(m.on_crash().is_none());
        assert_eq!(m.fatal(), 1);
        assert_eq!(m.restarts(), 0);
    }

    #[test]
    fn checkpoint_ring_is_bounded() {
        let mut m = SnapshotManager::new(2);
        for i in 0..5 {
            m.checkpoint(st(0x1000 + i, i));
        }
        assert_eq!(m.depth(), 2);
        assert_eq!(m.latest().unwrap().rip, 0x1004);
    }

    #[test]
    fn survives_repeated_crashes() {
        let mut m = SnapshotManager::new(8);
        m.checkpoint(st(0x500, 0));
        for _ in 0..10 {
            let r = m.on_crash();
            assert!(r.is_some());
            // analysis continues, taking a fresh checkpoint after resume
            m.checkpoint(st(0x600, 99));
        }
        assert_eq!(m.restarts(), 10);
    }
}
