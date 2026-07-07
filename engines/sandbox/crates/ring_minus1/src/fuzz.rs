//! Snapshot-fuzzing core (plan D25 / §10). The ring -1 VMM owns the *fast path*
//! of a fuzz iteration: restore a guest snapshot, let the anchor inject a mutated
//! input, resume the guest until it reaches a boundary (the target's return RIP,
//! a fault, or the per-iteration exit budget), and account edge coverage as the
//! control flow is observed. The ring-3 `snapshot_fuzz` engine owns the *slow
//! path* (mutation, corpus, scheduling) and drives this via VMCALLs.
//!
//! Coverage is an AFL-style edge bitmap: each observed control-flow edge hashes
//! into a fixed bucket, and a companion "virgin" map tracks which buckets have
//! ever been touched so an iteration can report how many *new* edges it hit —
//! the signal the scheduler uses to decide whether an input is interesting.
//!
//! Everything here is fixed-size and allocation-free (ring -1 has no heap).

/// Number of edge buckets. 64 KiB matches AFL's default `MAP_SIZE` and keeps
/// hash collisions low for the small routines a decrypt-stub fuzzer targets.
pub const COV_MAP_SIZE: usize = 1 << 16;
const COV_MASK: u64 = (COV_MAP_SIZE as u64) - 1;

/// How a single fuzz iteration ended. Encoded into the `FuzzRun` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzOutcome {
    /// The guest reached the configured return RIP cleanly.
    Normal = 0,
    /// The guest faulted (triple fault / unexpected exception) — a crash.
    Crash = 1,
    /// The exit budget was exhausted before hitting the boundary (hang).
    Timeout = 2,
    /// The session was not armed or the snapshot slot was invalid.
    Error = 3,
}

impl FuzzOutcome {
    pub fn as_u64(self) -> u64 {
        self as u64
    }
}

/// Per-CPU snapshot-fuzzing session.
pub struct FuzzSession {
    armed: bool,
    /// Snapshot slot restored at the start of every iteration.
    snapshot_slot: usize,
    /// Guest-virtual address the anchor writes the mutated input to.
    input_gva: u64,
    /// Maximum input length the harness will consume.
    input_cap: u64,
    /// RIP that marks a clean end of the fuzzed routine.
    return_rip: u64,
    /// Upper bound on VM-exits serviced per iteration before declaring a hang.
    exit_budget: u32,
    /// Edge hit counts for the current iteration.
    cov: [u8; COV_MAP_SIZE],
    /// Buckets ever touched across the whole campaign (AFL "virgin" map, but we
    /// store *seen* bits: a set bit means "already discovered").
    seen: [u8; COV_MAP_SIZE],
    /// Previous block id, shifted, for edge hashing.
    prev_loc: u64,
    /// Edges newly discovered during the last iteration.
    new_edges: u32,
    /// Total iterations run this campaign.
    iterations: u64,
}

impl FuzzSession {
    pub const fn new() -> Self {
        FuzzSession {
            armed: false,
            snapshot_slot: 0,
            input_gva: 0,
            input_cap: 0,
            return_rip: 0,
            exit_budget: 0,
            cov: [0u8; COV_MAP_SIZE],
            seen: [0u8; COV_MAP_SIZE],
            prev_loc: 0,
            new_edges: 0,
            iterations: 0,
        }
    }

    /// Arm the session for a slot and input location; clears both coverage maps.
    pub fn init(&mut self, slot: usize, input_gva: u64, exit_budget: u32) {
        self.armed = true;
        self.snapshot_slot = slot;
        self.input_gva = input_gva;
        self.exit_budget = if exit_budget == 0 { 1 << 20 } else { exit_budget };
        self.return_rip = 0;
        self.input_cap = 0;
        self.prev_loc = 0;
        self.new_edges = 0;
        self.iterations = 0;
        // Only the discovery map spans the whole campaign; wipe it on arm.
        self.seen = [0u8; COV_MAP_SIZE];
        self.cov = [0u8; COV_MAP_SIZE];
    }

    /// Configure the boundary RIP and input-length cap for iterations.
    pub fn set_input(&mut self, return_rip: u64, input_cap: u64) -> bool {
        if !self.armed {
            return false;
        }
        self.return_rip = return_rip;
        self.input_cap = input_cap;
        true
    }

    #[inline]
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    #[inline]
    pub fn snapshot_slot(&self) -> usize {
        self.snapshot_slot
    }

    #[inline]
    pub fn return_rip(&self) -> u64 {
        self.return_rip
    }

    #[inline]
    pub fn exit_budget(&self) -> u32 {
        self.exit_budget
    }

    #[inline]
    pub fn input_location(&self) -> (u64, u64) {
        (self.input_gva, self.input_cap)
    }

    /// Begin a fresh iteration: reset the per-run hit map and edge origin.
    pub fn begin_iteration(&mut self) {
        self.cov = [0u8; COV_MAP_SIZE];
        self.prev_loc = 0;
        self.new_edges = 0;
        self.iterations = self.iterations.wrapping_add(1);
    }

    /// Record one control-flow edge into `block_id` (a guest RIP or IPT-decoded
    /// basic-block address). Uses AFL's edge hash so A→B and B→A differ.
    #[inline]
    pub fn record_edge(&mut self, block_id: u64) {
        let cur = (block_id >> 4) & COV_MASK;
        let idx = ((cur ^ self.prev_loc) & COV_MASK) as usize;
        let bucket = &mut self.cov[idx];
        *bucket = bucket.saturating_add(1);
        // First hit of this bucket in the campaign → newly discovered edge.
        if self.seen[idx] == 0 {
            self.seen[idx] = 1;
            self.new_edges = self.new_edges.saturating_add(1);
        }
        self.prev_loc = cur >> 1;
    }

    /// Number of edges discovered in the last iteration that were never seen
    /// before this campaign — the "interesting input" signal for the scheduler.
    #[inline]
    pub fn new_edge_count(&self) -> u32 {
        self.new_edges
    }

    #[inline]
    pub fn iterations(&self) -> u64 {
        self.iterations
    }

    /// Tear the session down and drop coverage.
    pub fn reset(&mut self) {
        self.armed = false;
        self.snapshot_slot = 0;
        self.input_gva = 0;
        self.input_cap = 0;
        self.return_rip = 0;
        self.exit_budget = 0;
        self.prev_loc = 0;
        self.new_edges = 0;
        self.iterations = 0;
        self.cov = [0u8; COV_MAP_SIZE];
        self.seen = [0u8; COV_MAP_SIZE];
    }
}

impl Default for FuzzSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_and_configure() {
        let mut s = FuzzSession::new();
        assert!(!s.is_armed());
        s.init(2, 0x1_0000, 4096);
        assert!(s.is_armed());
        assert_eq!(s.snapshot_slot(), 2);
        assert!(s.set_input(0xdead_beef, 256));
        assert_eq!(s.return_rip(), 0xdead_beef);
        assert_eq!(s.input_location(), (0x1_0000, 256));
    }

    #[test]
    fn set_input_requires_arm() {
        let mut s = FuzzSession::new();
        assert!(!s.set_input(0x1000, 16));
    }

    #[test]
    fn new_edges_counted_once_per_campaign() {
        let mut s = FuzzSession::new();
        s.init(0, 0, 1024);

        s.begin_iteration();
        s.record_edge(0x1000);
        s.record_edge(0x2000);
        s.record_edge(0x3000);
        let first = s.new_edge_count();
        assert!(first >= 1);

        // Replaying the same path discovers nothing new.
        s.begin_iteration();
        s.record_edge(0x1000);
        s.record_edge(0x2000);
        s.record_edge(0x3000);
        assert_eq!(s.new_edge_count(), 0);

        // A divergent path discovers at least one new edge.
        s.begin_iteration();
        s.record_edge(0x1000);
        s.record_edge(0x9999);
        assert!(s.new_edge_count() >= 1);
    }

    #[test]
    fn iterations_increment() {
        let mut s = FuzzSession::new();
        s.init(0, 0, 16);
        s.begin_iteration();
        s.begin_iteration();
        assert_eq!(s.iterations(), 2);
    }

    #[test]
    fn reset_disarms() {
        let mut s = FuzzSession::new();
        s.init(1, 0x2000, 64);
        s.begin_iteration();
        s.record_edge(0x4000);
        s.reset();
        assert!(!s.is_armed());
        assert_eq!(s.new_edge_count(), 0);
        assert_eq!(s.iterations(), 0);
    }
}
