//! Generic (signatureless) VM dispatcher discovery — Masterplan v8 Part 1.2.
//!
//! Any bytecode VM must implement a fetch–decode–dispatch loop: a central block
//! reads a virtual instruction pointer, decodes it, and branches to one of many
//! handler blocks. In a CFG this appears as a "star topology": one hub block
//! with a large fan-out to many handler blocks that each loop back to the hub.
//!
//! This module detects that topology two complementary ways, both signatureless:
//!
//! 1. **Structural** ([`VmDiscovery`] over a [`Cfg`]) — the static "star" shape.
//! 2. **Trace-based** ([`TraceVmDiscovery`] over an executed block trace) — the
//!    *dynamic* signature: one address is re-entered far more often than any
//!    other (the dispatch loop) and fans out to many distinct successors. This
//!    catches VMs whose static CFG is obscured (indirect/computed dispatch,
//!    self-modifying decode) but whose runtime behaviour still loops through a
//!    hot hub. Both feed the VTIL lifter.

use std::collections::{BTreeMap, BTreeSet};

/// A minimal control-flow graph: block id → list of successor block ids.
#[derive(Debug, Clone, Default)]
pub struct Cfg {
    /// successors[b] = blocks reachable by a branch out of block `b`.
    pub successors: BTreeMap<u32, Vec<u32>>,
}

impl Cfg {
    pub fn new() -> Self {
        Cfg::default()
    }

    pub fn add_edge(&mut self, from: u32, to: u32) {
        self.successors.entry(from).or_default().push(to);
        self.successors.entry(to).or_default();
    }

    fn blocks(&self) -> impl Iterator<Item = u32> + '_ {
        self.successors.keys().copied()
    }

    /// In-degree of each block (how many blocks branch *to* it).
    fn in_degrees(&self) -> BTreeMap<u32, usize> {
        let mut deg: BTreeMap<u32, usize> = self.successors.keys().map(|&b| (b, 0)).collect();
        for succs in self.successors.values() {
            for &s in succs {
                *deg.entry(s).or_insert(0) += 1;
            }
        }
        deg
    }
}

/// A candidate VM dispatcher identified by structural analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchCandidate {
    /// The hub block id.
    pub dispatcher_block: u32,
    /// Blocks classified as handlers (reachable from the hub, loop back to it).
    pub handler_blocks: Vec<u32>,
    /// Fan-out (number of distinct successors of the hub).
    pub fan_out: usize,
    /// Confidence score 0.0–1.0 from the structural heuristic.
    pub confidence: f64,
}

/// Structural VM discovery over a CFG.
pub struct VmDiscovery {
    /// Minimum fan-out to consider a block a dispatcher hub.
    min_fan_out: usize,
}

impl VmDiscovery {
    pub fn new() -> Self {
        VmDiscovery { min_fan_out: 8 }
    }

    pub fn with_min_fan_out(mut self, n: usize) -> Self {
        self.min_fan_out = n;
        self
    }

    /// Find the most likely VM dispatcher in a CFG, if any.
    ///
    /// Heuristic: the hub is the block with the largest fan-out whose successors
    /// (handlers) predominantly branch back to it (star topology). Confidence
    /// grows with fan-out and with the fraction of successors that loop back.
    pub fn find_dispatcher(&self, cfg: &Cfg) -> Option<DispatchCandidate> {
        let in_deg = cfg.in_degrees();
        let mut best: Option<DispatchCandidate> = None;

        for hub in cfg.blocks() {
            let succs: BTreeSet<u32> = cfg
                .successors
                .get(&hub)
                .map(|v| v.iter().copied().collect())
                .unwrap_or_default();
            let fan_out = succs.len();
            if fan_out < self.min_fan_out {
                continue;
            }

            // Count handlers that loop back to the hub (star topology signature).
            let loop_back = succs
                .iter()
                .filter(|&&h| {
                    cfg.successors
                        .get(&h)
                        .map(|s| s.contains(&hub))
                        .unwrap_or(false)
                })
                .count();

            let loop_back_ratio = loop_back as f64 / fan_out as f64;
            // The hub itself should have high in-degree (handlers return to it).
            let hub_in = *in_deg.get(&hub).unwrap_or(&0);

            // Confidence: blend of fan-out magnitude and loop-back ratio.
            let fan_score = (fan_out as f64 / (fan_out as f64 + 16.0)).min(1.0);
            let confidence = 0.5 * loop_back_ratio + 0.4 * fan_score
                + 0.1 * (hub_in as f64 / (hub_in as f64 + 8.0));

            let candidate = DispatchCandidate {
                dispatcher_block: hub,
                handler_blocks: succs.iter().copied().collect(),
                fan_out,
                confidence,
            };

            if best.as_ref().map(|b| candidate.confidence > b.confidence).unwrap_or(true) {
                best = Some(candidate);
            }
        }

        best.filter(|c| c.confidence >= 0.4)
    }
}

impl Default for VmDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

/// A candidate VM dispatcher identified from a runtime execution trace.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceDispatchCandidate {
    /// The hot dispatcher address/block.
    pub dispatcher: u32,
    /// How many times the dispatcher was entered.
    pub visits: u64,
    /// Distinct successors observed immediately after the dispatcher (handlers).
    pub distinct_handlers: usize,
    /// Fraction of all trace steps that pass through the dispatcher.
    pub hotness: f64,
    /// Confidence 0.0–1.0.
    pub confidence: f64,
}

/// Trace-based (dynamic) VM dispatcher discovery.
pub struct TraceVmDiscovery {
    /// Minimum distinct successors for the hot block to look like a dispatcher.
    min_distinct_handlers: usize,
    /// Minimum times the hot block must be entered.
    min_visits: u64,
}

impl TraceVmDiscovery {
    pub fn new() -> Self {
        TraceVmDiscovery { min_distinct_handlers: 6, min_visits: 12 }
    }

    pub fn with_thresholds(mut self, min_distinct_handlers: usize, min_visits: u64) -> Self {
        self.min_distinct_handlers = min_distinct_handlers;
        self.min_visits = min_visits;
        self
    }

    /// Analyse an ordered trace of executed block addresses. Returns the most
    /// likely VM dispatcher, if the dynamic signature is present.
    ///
    /// Signature: the most-visited block is entered `min_visits`+ times, fans
    /// out to `min_distinct_handlers`+ distinct successors, and accounts for a
    /// meaningful share of all steps. A tight non-VM loop fails the fan-out test
    /// (it revisits the same 1–2 successors), so it is not misclassified.
    pub fn find_dispatcher(&self, trace: &[u32]) -> Option<TraceDispatchCandidate> {
        if trace.len() < 2 {
            return None;
        }
        let mut visits: BTreeMap<u32, u64> = BTreeMap::new();
        let mut successors: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for w in trace.windows(2) {
            *visits.entry(w[0]).or_insert(0) += 1;
            successors.entry(w[0]).or_default().insert(w[1]);
        }

        let total = trace.len() as f64;
        let mut best: Option<TraceDispatchCandidate> = None;
        for (&block, &v) in &visits {
            let distinct = successors.get(&block).map(|s| s.len()).unwrap_or(0);
            if v < self.min_visits || distinct < self.min_distinct_handlers {
                continue;
            }
            let hotness = v as f64 / total;
            let visit_score = (v as f64 / (v as f64 + 32.0)).min(1.0);
            let handler_score = (distinct as f64 / (distinct as f64 + 12.0)).min(1.0);
            let confidence = 0.45 * handler_score + 0.35 * visit_score + 0.20 * hotness.min(1.0);
            let cand = TraceDispatchCandidate {
                dispatcher: block,
                visits: v,
                distinct_handlers: distinct,
                hotness,
                confidence,
            };
            if best.as_ref().map(|b| cand.confidence > b.confidence).unwrap_or(true) {
                best = Some(cand);
            }
        }
        best.filter(|c| c.confidence >= 0.4)
    }
}

impl Default for TraceVmDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a star-topology CFG: hub 0 → handlers 1..=n, each handler → hub.
    fn star_cfg(n: u32) -> Cfg {
        let mut cfg = Cfg::new();
        for h in 1..=n {
            cfg.add_edge(0, h);
            cfg.add_edge(h, 0);
        }
        cfg
    }

    #[test]
    fn detects_vm_star_topology() {
        let cfg = star_cfg(20);
        let d = VmDiscovery::new();
        let cand = d.find_dispatcher(&cfg).expect("should find dispatcher");
        assert_eq!(cand.dispatcher_block, 0);
        assert_eq!(cand.fan_out, 20);
        assert!(cand.confidence > 0.7, "confidence was {}", cand.confidence);
    }

    #[test]
    fn ignores_small_fan_out() {
        // A simple linear chain — no VM.
        let mut cfg = Cfg::new();
        cfg.add_edge(0, 1);
        cfg.add_edge(1, 2);
        cfg.add_edge(2, 3);
        let d = VmDiscovery::new();
        assert!(d.find_dispatcher(&cfg).is_none());
    }

    #[test]
    fn tunable_threshold() {
        let cfg = star_cfg(10);
        let strict = VmDiscovery::new().with_min_fan_out(16);
        assert!(strict.find_dispatcher(&cfg).is_none());
        let lax = VmDiscovery::new().with_min_fan_out(4);
        assert!(lax.find_dispatcher(&cfg).is_some());
    }

    /// Build a dispatch-loop trace: hub 100 alternating with handlers 1..=n.
    fn dispatch_trace(n: u32, rounds: u32) -> Vec<u32> {
        let mut t = Vec::new();
        for r in 0..rounds {
            t.push(100);
            t.push(1 + (r % n));
        }
        t
    }

    #[test]
    fn trace_detects_dispatch_loop() {
        let trace = dispatch_trace(10, 40);
        let d = TraceVmDiscovery::new();
        let cand = d.find_dispatcher(&trace).expect("should find dispatcher");
        assert_eq!(cand.dispatcher, 100);
        assert_eq!(cand.distinct_handlers, 10);
        assert!(cand.visits >= 12);
        assert!(cand.confidence >= 0.4, "confidence was {}", cand.confidence);
    }

    #[test]
    fn trace_ignores_tight_non_vm_loop() {
        // A hot loop that only ever bounces between two blocks — not a VM.
        let mut trace = Vec::new();
        for _ in 0..100 {
            trace.push(7);
            trace.push(8);
        }
        let d = TraceVmDiscovery::new();
        assert!(d.find_dispatcher(&trace).is_none());
    }

    #[test]
    fn trace_respects_thresholds() {
        let trace = dispatch_trace(6, 30);
        let strict = TraceVmDiscovery::new().with_thresholds(12, 12);
        assert!(strict.find_dispatcher(&trace).is_none());
        let lax = TraceVmDiscovery::new().with_thresholds(4, 8);
        assert!(lax.find_dispatcher(&trace).is_some());
    }

    #[test]
    fn trace_empty_is_none() {
        let d = TraceVmDiscovery::new();
        assert!(d.find_dispatcher(&[]).is_none());
        assert!(d.find_dispatcher(&[42]).is_none());
    }
}
