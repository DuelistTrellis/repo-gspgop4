//! Time-Travel Debugging record/replay (plan §10, D25). While a routine of
//! interest executes under the VMM we capture a compact per-basic-block frame —
//! the guest RIP plus the live GPR block — into a fixed ring buffer. Replaying a
//! frame reloads its register state so the ring-0 anchor / ring-3 UI can step
//! backwards and forwards through the recorded execution without re-running the
//! guest.
//!
//! Memory deltas are intentionally *not* stored inline here: the anchor owns the
//! copy-on-write page set (mirroring the snapshot design) and pairs each frame
//! index with its dirty-page delta out-of-band. This keeps ring -1 allocation-
//! free while still giving ring 3 a reversible trace.

use crate::cpu::GuestRegs;

/// Recorded frames kept in the ring. Sized for a single decrypt/unpack routine;
/// the anchor drains and re-arms for longer captures.
pub const MAX_FRAMES: usize = 4096;

/// One recorded execution point.
#[derive(Clone, Copy)]
pub struct TtdFrame {
    pub rip: u64,
    pub regs: GuestRegs,
}

impl TtdFrame {
    const EMPTY: TtdFrame = TtdFrame {
        rip: 0,
        regs: GuestRegs {
            rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: 0,
            r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        },
    };
}

/// Fixed-capacity TTD recorder/replayer.
pub struct Ttd {
    recording: bool,
    frames: [TtdFrame; MAX_FRAMES],
    /// Number of frames written (saturates at [`MAX_FRAMES`]).
    count: usize,
    /// Caller-requested cap on frames for this recording.
    limit: usize,
}

impl Ttd {
    pub const fn new() -> Self {
        Ttd {
            recording: false,
            frames: [TtdFrame::EMPTY; MAX_FRAMES],
            count: 0,
            limit: MAX_FRAMES,
        }
    }

    /// Start a recording, keeping at most `max_frames` (clamped to capacity).
    pub fn record_start(&mut self, max_frames: usize) {
        self.recording = true;
        self.count = 0;
        self.limit = if max_frames == 0 || max_frames > MAX_FRAMES {
            MAX_FRAMES
        } else {
            max_frames
        };
    }

    /// Append one frame if recording and within the limit. Returns false once the
    /// ring is full (the caller should stop / drain).
    pub fn record(&mut self, rip: u64, regs: &GuestRegs) -> bool {
        if !self.recording || self.count >= self.limit {
            return false;
        }
        self.frames[self.count] = TtdFrame { rip, regs: *regs };
        self.count += 1;
        true
    }

    /// Stop recording; returns the number of frames captured.
    pub fn record_stop(&mut self) -> usize {
        self.recording = false;
        self.count
    }

    #[inline]
    pub fn is_recording(&self) -> bool {
        self.recording
    }

    #[inline]
    pub fn frame_count(&self) -> usize {
        self.count
    }

    /// Fetch a recorded frame by index for replay.
    pub fn frame(&self, index: usize) -> Option<&TtdFrame> {
        if index < self.count {
            Some(&self.frames[index])
        } else {
            None
        }
    }

    /// Drop the recording.
    pub fn reset(&mut self) {
        self.recording = false;
        self.count = 0;
        self.limit = MAX_FRAMES;
    }
}

impl Default for Ttd {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs_with_rax(rax: u64) -> GuestRegs {
        let mut r = GuestRegs::default();
        r.rax = rax;
        r
    }

    #[test]
    fn records_and_replays_frames() {
        let mut t = Ttd::new();
        assert!(!t.is_recording());
        t.record_start(8);
        assert!(t.is_recording());

        assert!(t.record(0x1000, &regs_with_rax(1)));
        assert!(t.record(0x1010, &regs_with_rax(2)));
        assert_eq!(t.record_stop(), 2);
        assert!(!t.is_recording());

        assert_eq!(t.frame(0).unwrap().rip, 0x1000);
        assert_eq!(t.frame(1).unwrap().regs.rax, 2);
        assert!(t.frame(2).is_none());
    }

    #[test]
    fn honours_frame_limit() {
        let mut t = Ttd::new();
        t.record_start(2);
        assert!(t.record(0x1, &GuestRegs::default()));
        assert!(t.record(0x2, &GuestRegs::default()));
        // Third exceeds the limit.
        assert!(!t.record(0x3, &GuestRegs::default()));
        assert_eq!(t.frame_count(), 2);
    }

    #[test]
    fn record_ignored_when_not_recording() {
        let mut t = Ttd::new();
        assert!(!t.record(0x1, &GuestRegs::default()));
        assert_eq!(t.frame_count(), 0);
    }

    #[test]
    fn reset_clears() {
        let mut t = Ttd::new();
        t.record_start(4);
        t.record(0x1, &GuestRegs::default());
        t.reset();
        assert_eq!(t.frame_count(), 0);
        assert!(!t.is_recording());
    }
}
