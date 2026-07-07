//! Lightweight guest snapshots for snapshot-fuzzing (plan D25). A snapshot here
//! captures the *register* state (GPRs + the natural-width VMCS fields) plus a
//! copy-on-write marker set; full dirty-page tracking is driven by the ring-0
//! anchor which owns the backing frames. Restoring rewinds the guest to a saved
//! point so a fuzzer can re-run a decrypt routine with mutated input.

use crate::cpu::GuestRegs;

/// Snapshot slots available to `SnapshotSave`/`SnapshotRestore` hypercalls.
pub const MAX_SLOTS: usize = 8;

/// Captured guest state for one slot.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub regs: GuestRegs,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr3: u64,
    pub valid: bool,
}

impl Snapshot {
    const EMPTY: Snapshot = Snapshot {
        regs: GuestRegs {
            rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: 0,
            r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        },
        rip: 0,
        rsp: 0,
        rflags: 0,
        cr3: 0,
        valid: false,
    };
}

/// A fixed bank of snapshot slots (no allocator needed in ring -1).
pub struct SnapshotStore {
    slots: [Snapshot; MAX_SLOTS],
}

impl SnapshotStore {
    pub const fn new() -> Self {
        SnapshotStore {
            slots: [Snapshot::EMPTY; MAX_SLOTS],
        }
    }

    pub fn save(&mut self, slot: usize, snap: Snapshot) -> bool {
        if slot >= MAX_SLOTS {
            return false;
        }
        self.slots[slot] = Snapshot {
            valid: true,
            ..snap
        };
        true
    }

    pub fn restore(&self, slot: usize) -> Option<Snapshot> {
        if slot >= MAX_SLOTS {
            return None;
        }
        let s = self.slots[slot];
        if s.valid {
            Some(s)
        } else {
            None
        }
    }
}
