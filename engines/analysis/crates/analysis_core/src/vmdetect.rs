//! Agnostic VM-dispatcher detection — Masterplan v8.0 Part 1 §2
//! ("Heuristic VM Devirtualization").
//!
//! A custom/private virtual machine cannot be recognised by opcode tables, but
//! its *control-flow shape* is invariant: a bytecode interpreter is a
//! fetch-decode-dispatch loop, so its CFG has a distinctive **star topology** —
//! one central dispatcher block that branches to hundreds of handler blocks,
//! each of which loops back to the dispatcher to fetch the next virtual
//! instruction.
//!
//! This module classifies that shape from a bare CFG (block ids + edges), with
//! no dependency on the protector. When a hub is found, its radial blocks are
//! the handlers to lift into VTIL. Pure algorithm → unit-tested on any host.

use std::collections::{BTreeMap, BTreeSet};

/// A minimal control-flow graph: directed edges between basic-block ids.
#[derive(Debug, Default, Clone)]
pub struct Cfg {
    nodes: BTreeSet<u32>,
    edges: Vec<(u32, u32)>,
}

impl Cfg {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a directed edge `from -> to` (endpoints are registered as nodes).
    pub fn edge(&mut self, from: u32, to: u32) {
        self.nodes.insert(from);
        self.nodes.insert(to);
        self.edges.push((from, to));
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Cyclomatic complexity M = E - N + 2 (single connected component assumed).
    /// A flattened dispatcher inflates this dramatically vs. straight-line code.
    pub fn cyclomatic_complexity(&self) -> i64 {
        self.edge_count() as i64 - self.node_count() as i64 + 2
    }

    fn out_degrees(&self) -> BTreeMap<u32, usize> {
        let mut d: BTreeMap<u32, usize> = self.nodes.iter().map(|&n| (n, 0)).collect();
        for &(f, _) in &self.edges {
            *d.entry(f).or_default() += 1;
        }
        d
    }
}

/// Result of classifying a CFG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatcherReport {
    /// The dispatcher hub block id.
    pub hub: u32,
    /// Number of handler blocks the hub branches to.
    pub fanout: usize,
    /// Handlers that loop back to the hub (fetch-decode-dispatch confirmation).
    pub returning_handlers: usize,
    /// CFG cyclomatic complexity.
    pub cyclomatic: i64,
    /// Handler block ids (targets of the hub).
    pub handlers: Vec<u32>,
}

/// Tunables for the classifier.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// Minimum hub fan-out to even be considered a dispatcher.
    pub min_fanout: usize,
    /// Hub fan-out must be at least this multiple of the average out-degree.
    pub hub_ratio: usize,
    /// At least this fraction (×100) of handlers must loop back to the hub.
    pub min_return_pct: usize,
}

impl Default for Params {
    fn default() -> Self {
        Params { min_fanout: 8, hub_ratio: 4, min_return_pct: 50 }
    }
}

/// Classify a CFG: returns a [`DispatcherReport`] iff a VM-dispatcher star
/// topology is detected under `params`.
pub fn detect_dispatcher(cfg: &Cfg, params: Params) -> Option<DispatcherReport> {
    if cfg.node_count() < params.min_fanout + 1 {
        return None;
    }
    let degrees = cfg.out_degrees();
    let total: usize = degrees.values().sum();
    let avg = (total as f64 / degrees.len().max(1) as f64).max(1.0);

    // Hub = node with the maximum out-degree.
    let (&hub, &fanout) = degrees.iter().max_by_key(|(_, &d)| d)?;
    if fanout < params.min_fanout || (fanout as f64) < avg * params.hub_ratio as f64 {
        return None;
    }

    // Handlers = distinct successors of the hub.
    let handlers: Vec<u32> = {
        let mut set = BTreeSet::new();
        for &(f, t) in cfg.edges.iter() {
            if f == hub {
                set.insert(t);
            }
        }
        set.into_iter().collect()
    };

    // Count handlers that branch back to the hub (the dispatch loop).
    let back: BTreeSet<u32> = cfg
        .edges
        .iter()
        .filter(|&&(f, t)| t == hub && handlers.contains(&f))
        .map(|&(f, _)| f)
        .collect();
    let returning = back.len();

    let return_pct = returning * 100 / handlers.len().max(1);
    if return_pct < params.min_return_pct {
        return None;
    }

    Some(DispatcherReport {
        hub,
        fanout,
        returning_handlers: returning,
        cyclomatic: cfg.cyclomatic_complexity(),
        handlers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a star: hub 0 branches to `n` handlers, each loops back to 0.
    fn vm_star(n: u32) -> Cfg {
        let mut c = Cfg::new();
        for h in 1..=n {
            c.edge(0, h); // dispatch
            c.edge(h, 0); // fetch next
        }
        c
    }

    #[test]
    fn detects_vm_dispatcher_star() {
        let cfg = vm_star(32);
        let r = detect_dispatcher(&cfg, Params::default()).expect("must detect VM");
        assert_eq!(r.hub, 0);
        assert_eq!(r.fanout, 32);
        assert_eq!(r.returning_handlers, 32);
        assert_eq!(r.handlers.len(), 32);
        // 64 edges, 33 nodes → M = 64 - 33 + 2 = 33
        assert_eq!(r.cyclomatic, 33);
    }

    #[test]
    fn straight_line_code_is_not_a_dispatcher() {
        // 0->1->2->...->20, no hub.
        let mut c = Cfg::new();
        for i in 0..20 {
            c.edge(i, i + 1);
        }
        assert!(detect_dispatcher(&c, Params::default()).is_none());
    }

    #[test]
    fn wide_switch_without_return_edges_is_rejected() {
        // A jump table (hub fans out) but handlers fall through elsewhere, not
        // back to the hub → not a fetch-decode-dispatch loop.
        let mut c = Cfg::new();
        for h in 1..=20 {
            c.edge(0, h);
            c.edge(h, 100); // all converge to a common exit, not the hub
        }
        c.edge(100, 101);
        assert!(detect_dispatcher(&c, Params::default()).is_none());
    }

    #[test]
    fn small_graph_below_min_fanout_is_ignored() {
        let cfg = vm_star(3);
        assert!(detect_dispatcher(&cfg, Params::default()).is_none());
    }
}
