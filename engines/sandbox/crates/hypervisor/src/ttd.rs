//! Intel-PT time-travel model — the "hypervisor rewind" primitive (Masterplan
//! v6.0 phase D0 / Innovation II), host-testable.
//!
//! The VMM programs Intel Processor Trace to log the guest's taken branches into
//! a ToPA ring buffer (see `ring_minus1::ipt`). Ring 3 later decodes that buffer
//! back into an executed control-flow sequence, which drives (a) coverage
//! feedback for snapshot-fuzzing and (b) "rewind to the last time we were at
//! address X" for time-travel debugging.
//!
//! This module models the decoded side: a bounded ring buffer of taken edges
//! plus the reconstruction/coverage/rewind queries built on top of it. The MSR
//! programming and ToPA plumbing live in the no_std `ring_minus1` crate.

use std::collections::BTreeSet;

/// One taken branch: `from` (branch site) → `to` (target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub from: u64,
    pub to: u64,
}

/// A fixed-capacity ring buffer of taken edges. Wrapping models a ToPA that
/// recycles its oldest entries once full (so a long run keeps only the most
/// recent `cap` edges — exactly what the hardware buffer gives us).
#[derive(Debug)]
pub struct TraceBuffer {
    buf: Vec<Edge>,
    cap: usize,
    head: usize,
    len: usize,
    /// Total edges ever pushed (including ones since overwritten).
    total: u64,
}

impl TraceBuffer {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        TraceBuffer { buf: Vec::with_capacity(cap), cap, head: 0, len: 0, total: 0 }
    }

    /// Record a taken edge.
    pub fn push(&mut self, e: Edge) {
        self.total += 1;
        if self.buf.len() < self.cap {
            self.buf.push(e);
            self.len = self.buf.len();
        } else {
            self.buf[self.head] = e;
            self.head = (self.head + 1) % self.cap;
        }
    }

    /// Whether the buffer has wrapped (older history was lost).
    pub fn wrapped(&self) -> bool {
        self.total as usize > self.cap
    }

    pub fn total_pushed(&self) -> u64 {
        self.total
    }

    /// Edges in execution order, oldest retained first.
    pub fn edges(&self) -> Vec<Edge> {
        if self.buf.len() < self.cap {
            self.buf.clone()
        } else {
            let mut out = Vec::with_capacity(self.cap);
            for i in 0..self.cap {
                out.push(self.buf[(self.head + i) % self.cap]);
            }
            out
        }
    }

    /// Reconstruct the executed block sequence: `from0, to0, to1, …`. Consecutive
    /// duplicates are collapsed (a fallthrough edge whose `from == prev.to`).
    pub fn reconstruct(&self) -> Vec<u64> {
        let edges = self.edges();
        let mut out = Vec::new();
        for e in edges {
            if out.last() != Some(&e.from) {
                out.push(e.from);
            }
            out.push(e.to);
        }
        out
    }

    /// Unique edges seen (coverage feedback for snapshot-fuzzing, D25).
    pub fn coverage(&self) -> BTreeSet<Edge> {
        self.edges().into_iter().collect()
    }

    /// Rewind: index (into `edges()`) of the most recent edge whose target is
    /// `addr` — i.e. "the last time control reached `addr`". `None` if `addr`
    /// is not in retained history.
    pub fn last_visit(&self, addr: u64) -> Option<usize> {
        let edges = self.edges();
        edges.iter().rposition(|e| e.to == addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(from: u64, to: u64) -> Edge {
        Edge { from, to }
    }

    #[test]
    fn records_and_reconstructs_flow() {
        let mut t = TraceBuffer::new(8);
        t.push(e(0x1000, 0x1010));
        t.push(e(0x1010, 0x1040));
        t.push(e(0x1040, 0x1010));
        assert!(!t.wrapped());
        // 0x1000 ->0x1010 ->0x1040 ->0x1010
        assert_eq!(t.reconstruct(), vec![0x1000, 0x1010, 0x1040, 0x1010]);
    }

    #[test]
    fn ring_buffer_wraps_and_keeps_recent() {
        let mut t = TraceBuffer::new(2);
        t.push(e(1, 2));
        t.push(e(2, 3));
        t.push(e(3, 4)); // evicts (1,2)
        assert!(t.wrapped());
        assert_eq!(t.total_pushed(), 3);
        assert_eq!(t.edges(), vec![e(2, 3), e(3, 4)]);
    }

    #[test]
    fn coverage_dedups_edges() {
        let mut t = TraceBuffer::new(8);
        t.push(e(1, 2));
        t.push(e(2, 1));
        t.push(e(1, 2)); // repeat edge
        assert_eq!(t.coverage().len(), 2);
    }

    #[test]
    fn rewind_finds_last_visit() {
        let mut t = TraceBuffer::new(8);
        t.push(e(1, 0x50));
        t.push(e(0x50, 0x60));
        t.push(e(0x60, 0x50)); // second visit to 0x50
        let idx = t.last_visit(0x50).unwrap();
        assert_eq!(t.edges()[idx], e(0x60, 0x50));
        assert!(t.last_visit(0xdead).is_none());
    }
}
