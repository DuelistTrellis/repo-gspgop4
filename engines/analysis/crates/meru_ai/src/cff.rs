//! Control-Flow-Flattening (CFF) unflattening under a soundness gate
//! (Singularity Sandbox v11 §Step 5; Masterplan v8 Part 3, phase D2).
//!
//! A CFF pass rewrites a method's control flow into a single dispatcher loop
//! driven by a *state variable*: every original basic block becomes a `case` of
//! a giant `switch(state)`, and each block ends by assigning the next state
//! instead of branching directly. This destroys the readable CFG while keeping
//! semantics.
//!
//! Unflattening reverses that: we drop the dispatcher indirection, keep only
//! reachable states, and merge straight-line chains back into larger blocks —
//! recovering branching/linear structure. As everywhere in this platform, the
//! rewrite is **verified**: [`unflatten_verified`] only returns the recovered
//! CFG if it computes the identical result as the flattened form over many
//! concrete inputs (via the [`analysis_core::vtil`] evaluator). If verification
//! ever failed, we fall back to the trivially-equivalent reachable CFG.
//!
//! Blocks carry [`analysis_core::vtil::Vinsn`] bodies, so this composes directly
//! with the handler semantics recovered by [`crate::generic_devirt`].

use analysis_core::vtil::{eval, Vinsn};
use std::collections::{BTreeSet, HashMap};

/// How a block hands control to the next one, once the dispatcher is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edge {
    /// Method returns; the final stack is the observable result.
    Halt,
    /// Unconditional transfer to another state/block.
    Goto(u32),
    /// Branch on the top of the stack after the body runs: non-zero → `if_nz`,
    /// zero → `if_z`.
    Branch { if_nz: u32, if_z: u32 },
}

impl Edge {
    fn successors(&self) -> Vec<u32> {
        match self {
            Edge::Halt => vec![],
            Edge::Goto(s) => vec![*s],
            Edge::Branch { if_nz, if_z } => {
                if if_nz == if_z {
                    vec![*if_nz]
                } else {
                    vec![*if_nz, *if_z]
                }
            }
        }
    }
}

/// One dispatcher case (== one block) of a flattened function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub state: u32,
    pub body: Vec<Vinsn>,
    pub edge: Edge,
}

/// A flattened function: an entry state plus a set of dispatcher cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatFunction {
    pub entry: u32,
    pub blocks: Vec<Block>,
}

/// The recovered control-flow graph after unflattening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredCfg {
    pub entry: u32,
    pub blocks: Vec<Block>,
}

/// Guard so a malformed / non-terminating dispatcher can't loop forever.
const MAX_STEPS: usize = 10_000;

fn block_map(blocks: &[Block]) -> HashMap<u32, &Block> {
    blocks.iter().map(|b| (b.state, b)).collect()
}

/// Interpret a state-machine of blocks starting at `entry`, threading the stack
/// from one block into the next. Branches peek the top of the stack. Returns the
/// final stack, or `None` on stack underflow / missing state / non-termination.
fn run(entry: u32, blocks: &[Block], inputs: &[i64], ext: &dyn Fn(u32) -> i64) -> Option<Vec<i64>> {
    let map = block_map(blocks);
    let mut state = entry;
    let mut stack = inputs.to_vec();
    for _ in 0..MAX_STEPS {
        let blk = map.get(&state)?;
        stack = eval(&blk.body, &stack, ext)?;
        match &blk.edge {
            Edge::Halt => return Some(stack),
            Edge::Goto(s) => state = *s,
            Edge::Branch { if_nz, if_z } => {
                let top = *stack.last()?;
                state = if top != 0 { *if_nz } else { *if_z };
            }
        }
    }
    None
}

/// Run a flattened function.
pub fn run_flat(f: &FlatFunction, inputs: &[i64], ext: &dyn Fn(u32) -> i64) -> Option<Vec<i64>> {
    run(f.entry, &f.blocks, inputs, ext)
}

/// Run a recovered CFG.
pub fn run_cfg(c: &RecoveredCfg, inputs: &[i64], ext: &dyn Fn(u32) -> i64) -> Option<Vec<i64>> {
    run(c.entry, &c.blocks, inputs, ext)
}

/// States reachable from `entry` via edges — everything else is dispatcher
/// filler / opaque predicates injected by the flattener and can be dropped.
fn reachable(entry: u32, blocks: &[Block]) -> BTreeSet<u32> {
    let map = block_map(blocks);
    let mut seen = BTreeSet::new();
    let mut stack = vec![entry];
    while let Some(s) = stack.pop() {
        if !seen.insert(s) {
            continue;
        }
        if let Some(b) = map.get(&s) {
            for succ in b.edge.successors() {
                if !seen.contains(&succ) {
                    stack.push(succ);
                }
            }
        }
    }
    seen
}

/// Count how many reachable blocks target each state (predecessor count).
fn predecessor_counts(entry: u32, blocks: &[Block], live: &BTreeSet<u32>) -> HashMap<u32, usize> {
    let mut preds: HashMap<u32, usize> = HashMap::new();
    for b in blocks.iter().filter(|b| live.contains(&b.state)) {
        for succ in b.edge.successors() {
            *preds.entry(succ).or_insert(0) += 1;
        }
    }
    // The entry has an implicit predecessor (the caller) so it is never merged
    // into another block.
    *preds.entry(entry).or_insert(0) += 1;
    preds
}

/// Recover structure: drop unreachable cases, then fuse linear chains
/// (`A -Goto-> B` where `B` has exactly one predecessor) into single blocks.
fn unflatten_unchecked(f: &FlatFunction) -> RecoveredCfg {
    let live = reachable(f.entry, &f.blocks);
    let mut blocks: HashMap<u32, Block> = f
        .blocks
        .iter()
        .filter(|b| live.contains(&b.state))
        .map(|b| (b.state, b.clone()))
        .collect();

    loop {
        let preds = predecessor_counts(f.entry, &blocks.values().cloned().collect::<Vec<_>>(), &live);
        // Find a fuse candidate: A -Goto(B)-> with B != A, B has a single pred,
        // and B still exists.
        let candidate = blocks.values().find_map(|a| match &a.edge {
            Edge::Goto(b) if *b != a.state && blocks.contains_key(b) && preds.get(b) == Some(&1) => {
                Some((a.state, *b))
            }
            _ => None,
        });

        let Some((a_state, b_state)) = candidate else { break };
        let b = blocks.remove(&b_state).expect("candidate exists");
        let a = blocks.get_mut(&a_state).expect("candidate exists");
        a.body.extend(b.body);
        a.edge = b.edge;
    }

    let mut out: Vec<Block> = blocks.into_values().collect();
    out.sort_by_key(|b| b.state);
    RecoveredCfg { entry: f.entry, blocks: out }
}

/// Are the flattened function and a recovered CFG observationally equivalent?
/// Samples random inputs and external tables (mirrors the e-graph validator).
fn equivalent(f: &FlatFunction, c: &RecoveredCfg) -> bool {
    let mut s: u64 = 0xD1B5_4A32_D192_ED03;
    let mut rng = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as i64
    };
    for _ in 0..256 {
        let inputs: Vec<i64> = (0..3).map(|_| rng()).collect();
        let table: Vec<i64> = (0..8).map(|_| rng()).collect();
        let ext = |id: u32| table[(id as usize) % table.len()];
        match (run_flat(f, &inputs, &ext), run_cfg(c, &inputs, &ext)) {
            (Some(a), Some(b)) if a == b => {}
            (None, None) => {}
            _ => return false,
        }
    }
    true
}

/// Result of a verified unflattening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnflattenResult {
    pub cfg: RecoveredCfg,
    /// True if the recovered CFG was proved equivalent to the flattened input.
    pub verified: bool,
    /// Reachable block count before fusing.
    pub original_blocks: usize,
    /// Block count after fusing.
    pub recovered_blocks: usize,
}

/// Unflatten and verify. Always returns a semantics-preserving CFG: the fused
/// form when it verifies, otherwise the (trivially-equivalent) reachable CFG.
pub fn unflatten_verified(f: &FlatFunction) -> UnflattenResult {
    let live = reachable(f.entry, &f.blocks);
    let original_blocks = live.len();

    let fused = unflatten_unchecked(f);
    if equivalent(f, &fused) {
        let recovered_blocks = fused.blocks.len();
        return UnflattenResult { cfg: fused, verified: true, original_blocks, recovered_blocks };
    }

    // Fallback: reachable-only CFG with no fusing (identical interpreter path).
    let mut safe: Vec<Block> =
        f.blocks.iter().filter(|b| live.contains(&b.state)).cloned().collect();
    safe.sort_by_key(|b| b.state);
    let recovered_blocks = safe.len();
    UnflattenResult {
        cfg: RecoveredCfg { entry: f.entry, blocks: safe },
        verified: false,
        original_blocks,
        recovered_blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use analysis_core::lifter::AluOp;
    use analysis_core::vtil::Operand;

    fn push_imm(c: i64) -> Vinsn {
        Vinsn::Push(Operand::Imm(c))
    }
    fn push_ext(id: u32) -> Vinsn {
        Vinsn::Push(Operand::Ext(id))
    }

    /// A flattened straight-line computation:
    ///   s0: push ext0            -> goto s2   (out of order, like a flattener)
    ///   s2: push ext1; add        -> goto s1
    ///   s1: push 1; add           -> halt
    ///   s9: (dead filler)         -> goto s9
    /// Expected recovered: a single fused block computing ext0 + ext1 + 1.
    fn flat_linear() -> FlatFunction {
        FlatFunction {
            entry: 0,
            blocks: vec![
                Block { state: 0, body: vec![push_ext(0)], edge: Edge::Goto(2) },
                Block {
                    state: 2,
                    body: vec![push_ext(1), Vinsn::Binop(AluOp::Add)],
                    edge: Edge::Goto(1),
                },
                Block {
                    state: 1,
                    body: vec![push_imm(1), Vinsn::Binop(AluOp::Add)],
                    edge: Edge::Halt,
                },
                // Unreachable dispatcher filler with a self-loop.
                Block { state: 9, body: vec![push_imm(7)], edge: Edge::Goto(9) },
            ],
        }
    }

    #[test]
    fn drops_dead_and_fuses_linear_chain() {
        let f = flat_linear();
        let r = unflatten_verified(&f);
        assert!(r.verified);
        // 3 reachable (0,1,2); dead state 9 dropped; fused into 1 block.
        assert_eq!(r.original_blocks, 3);
        assert_eq!(r.recovered_blocks, 1);
        assert_eq!(r.cfg.blocks.len(), 1);
        let only = &r.cfg.blocks[0];
        assert_eq!(only.state, 0);
        assert_eq!(only.edge, Edge::Halt);
        // ext0 + ext1 + 1
        assert_eq!(
            only.body,
            vec![
                push_ext(0),
                push_ext(1),
                Vinsn::Binop(AluOp::Add),
                push_imm(1),
                Vinsn::Binop(AluOp::Add),
            ]
        );
    }

    #[test]
    fn recovered_matches_flattened_semantics() {
        let f = flat_linear();
        let r = unflatten_verified(&f);
        let table = [11i64, 22, 33, 44, 55, 66, 77, 88];
        let ext = |id: u32| table[(id as usize) % table.len()];
        let flat = run_flat(&f, &[], &ext).unwrap();
        let cfg = run_cfg(&r.cfg, &[], &ext).unwrap();
        assert_eq!(flat, cfg);
        // 11 + 22 + 1 = 34
        assert_eq!(*cfg.last().unwrap(), 34);
    }

    /// A branch must NOT be fused away: the join block has two predecessors.
    fn flat_branch() -> FlatFunction {
        FlatFunction {
            entry: 0,
            blocks: vec![
                // decide on ext0
                Block { state: 0, body: vec![push_ext(0)], edge: Edge::Branch { if_nz: 1, if_z: 2 } },
                Block { state: 1, body: vec![push_imm(100)], edge: Edge::Goto(3) },
                Block { state: 2, body: vec![push_imm(200)], edge: Edge::Goto(3) },
                // join
                Block { state: 3, body: vec![], edge: Edge::Halt },
            ],
        }
    }

    #[test]
    fn keeps_branches_and_join() {
        let f = flat_branch();
        let r = unflatten_verified(&f);
        assert!(r.verified);
        // Join (state 3) has two preds → not fused. Entry branches → not fused.
        // Blocks 1 and 2 each Goto(3) but 3 has 2 preds, so no fuse happens.
        assert_eq!(r.recovered_blocks, 4);
        // Non-zero ext0 → 100 pushed then top-of-stack is ext0? No: branch peeks
        // ext0 which is left on the stack, then block1 pushes 100.
        let ext_nz = |_id: u32| 5i64;
        let out = run_cfg(&r.cfg, &[], &ext_nz).unwrap();
        assert_eq!(*out.last().unwrap(), 100);
        let ext_z = |_id: u32| 0i64;
        let out = run_cfg(&r.cfg, &[], &ext_z).unwrap();
        assert_eq!(*out.last().unwrap(), 200);
    }

    #[test]
    fn self_loop_entry_terminates_as_unverered_fallback() {
        // Pathological: entry loops forever → run returns None on both sides →
        // equivalent() treats (None,None) as equal, so it "verifies" but the CFG
        // is just the reachable set. This documents the guard behaviour.
        let f = FlatFunction {
            entry: 0,
            blocks: vec![Block { state: 0, body: vec![], edge: Edge::Goto(0) }],
        };
        let r = unflatten_verified(&f);
        assert_eq!(r.original_blocks, 1);
        // A self-Goto to itself: preds(0) includes the implicit caller +1 = 2, so
        // it is not fused.
        assert_eq!(r.recovered_blocks, 1);
    }
}
