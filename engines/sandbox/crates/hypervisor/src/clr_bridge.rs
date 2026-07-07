//! Cross-layer semantic bridge — Masterplan v7.0 Innovation V
//! (Ring-1 ↔ CLR Bridge), host-testable model.
//!
//! The managed agent `NrsAgent` (Ring 3, a CLR profiler) sees a method get
//! JIT-compiled and publishes `{ mdMethodDef token, physical address of the
//! generated native code, length }` into a lock-free **shared-memory ring
//! buffer**. The Ring-1 VMM consumes those records, maps the region in its EPT
//! tables, and *write-protects* it: if a native protector in the guest kernel
//! later tries to hook that JIT code, the VMM sees the write, rejects it, and
//! keeps the pristine method bytes.
//!
//! This module models both halves — the SPSC ring buffer and the EPT
//! write-guard — so the "publish a method, guard it, reject tamper" invariant is
//! unit-tested on any host. The real transport is shared physical memory; the
//! real guard is an EPT violation handler in `ring_minus1`.

use std::collections::VecDeque;

/// A JIT-compilation event published by the managed agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JitEvent {
    /// ECMA-335 metadata token of the method (`mdMethodDef`).
    pub method_token: u32,
    /// Physical address of the freshly generated native code.
    pub native_addr: u64,
    /// Length of the generated code.
    pub len: u32,
}

/// A bounded single-producer/single-consumer ring buffer, the shared-memory
/// transport between the Ring-3 agent and the Ring-1 VMM. On overflow the oldest
/// unconsumed record is dropped (and counted) rather than blocking the guest.
#[derive(Debug)]
pub struct RingBuffer {
    cap: usize,
    q: VecDeque<JitEvent>,
    dropped: u64,
    published: u64,
}

impl RingBuffer {
    pub fn new(cap: usize) -> Self {
        assert!(cap > 0, "ring buffer capacity must be > 0");
        RingBuffer { cap, q: VecDeque::with_capacity(cap), dropped: 0, published: 0 }
    }
    /// Producer side (agent): publish an event.
    pub fn publish(&mut self, ev: JitEvent) {
        if self.q.len() == self.cap {
            self.q.pop_front();
            self.dropped += 1;
        }
        self.q.push_back(ev);
        self.published += 1;
    }
    /// Consumer side (VMM): take the next event, if any.
    pub fn consume(&mut self) -> Option<JitEvent> {
        self.q.pop_front()
    }
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    pub fn published(&self) -> u64 {
        self.published
    }
    pub fn pending(&self) -> usize {
        self.q.len()
    }
}

/// A guarded JIT region tracked by the VMM.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GuardedRegion {
    method_token: u32,
    addr: u64,
    len: u32,
}

/// Outcome of a guest write that overlaps VMM-guarded memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteVerdict {
    /// Write does not touch any guarded region — allowed.
    Allowed,
    /// Write overlaps a guarded JIT region — rejected, pristine bytes kept.
    RejectedTamper { method_token: u32 },
}

/// The VMM-side EPT write-guard: consumes JIT events from the ring buffer and
/// rejects any guest write that overlaps a registered method's code.
#[derive(Debug, Default)]
pub struct EptGuard {
    regions: Vec<GuardedRegion>,
    rejected: u64,
}

impl EptGuard {
    pub fn new() -> Self {
        EptGuard::default()
    }

    /// Drain a ring buffer, registering every published method for protection.
    pub fn sync_from(&mut self, ring: &mut RingBuffer) -> usize {
        let mut n = 0;
        while let Some(ev) = ring.consume() {
            self.regions.push(GuardedRegion {
                method_token: ev.method_token,
                addr: ev.native_addr,
                len: ev.len,
            });
            n += 1;
        }
        n
    }

    pub fn guarded_methods(&self) -> usize {
        self.regions.len()
    }

    /// Evaluate a guest write to `[addr, addr+len)`.
    pub fn on_guest_write(&mut self, addr: u64, len: u32) -> WriteVerdict {
        let w_end = addr.saturating_add(len as u64);
        for r in &self.regions {
            let r_end = r.addr.saturating_add(r.len as u64);
            // Overlap iff the intervals intersect.
            if addr < r_end && r.addr < w_end {
                self.rejected += 1;
                return WriteVerdict::RejectedTamper { method_token: r.method_token };
            }
        }
        WriteVerdict::Allowed
    }

    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_is_spsc_fifo() {
        let mut r = RingBuffer::new(4);
        for t in 0..3 {
            r.publish(JitEvent { method_token: 0x0600_0000 + t, native_addr: 0x1000 * (t as u64 + 1), len: 64 });
        }
        assert_eq!(r.pending(), 3);
        assert_eq!(r.consume().unwrap().method_token, 0x0600_0000);
        assert_eq!(r.consume().unwrap().method_token, 0x0600_0001);
        assert_eq!(r.published(), 3);
    }

    #[test]
    fn ring_buffer_drops_oldest_on_overflow() {
        let mut r = RingBuffer::new(2);
        for t in 0..5 {
            r.publish(JitEvent { method_token: t, native_addr: t as u64, len: 1 });
        }
        assert_eq!(r.dropped(), 3);
        assert_eq!(r.pending(), 2);
        // Only the two most-recent survive.
        assert_eq!(r.consume().unwrap().method_token, 3);
        assert_eq!(r.consume().unwrap().method_token, 4);
    }

    #[test]
    fn vmm_guards_published_methods_and_rejects_hooks() {
        let mut ring = RingBuffer::new(8);
        ring.publish(JitEvent { method_token: 0x0600_00AA, native_addr: 0x140_0000, len: 0x80 });
        ring.publish(JitEvent { method_token: 0x0600_00BB, native_addr: 0x140_1000, len: 0x40 });

        let mut guard = EptGuard::new();
        assert_eq!(guard.sync_from(&mut ring), 2);
        assert_eq!(guard.guarded_methods(), 2);

        // A kernel protector tries to splice a hook into method AA's prologue.
        let v = guard.on_guest_write(0x140_0000, 5);
        assert_eq!(v, WriteVerdict::RejectedTamper { method_token: 0x0600_00AA });

        // A write far away from any JIT code is allowed.
        assert_eq!(guard.on_guest_write(0x200_0000, 16), WriteVerdict::Allowed);
        assert_eq!(guard.rejected(), 1);
    }

    #[test]
    fn overlap_at_region_tail_is_detected() {
        let mut ring = RingBuffer::new(2);
        ring.publish(JitEvent { method_token: 7, native_addr: 0x1000, len: 0x10 });
        let mut g = EptGuard::new();
        g.sync_from(&mut ring);
        // Write starts inside the region's last byte range.
        assert!(matches!(g.on_guest_write(0x100F, 8), WriteVerdict::RejectedTamper { .. }));
        // Write ending exactly at region start does not overlap.
        assert_eq!(g.on_guest_write(0x0FF0, 0x10), WriteVerdict::Allowed);
    }
}
