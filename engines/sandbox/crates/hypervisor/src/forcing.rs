//! Snapshot-based execution forcing — Masterplan v7.0 Innovation VI +
//! v8.0 Innovation XI (Concolic Execution Cascades), host-testable model.
//!
//! Protector logic hides behind branches that depend on things we cannot easily
//! fake (a file exists, a network reply, a registry value). Rather than solve
//! the condition, the orchestrator snapshots the machine state at every
//! conditional branch, forces the flag both ways, and explores **both**
//! successors. One pass enumerates every path through a flattened dispatcher and
//! surfaces the encrypted layers each hidden branch would have revealed.
//!
//! This models the state snapshot/restore and the both-branches path-tree
//! exploration (bounded to stay finite on loops). The real engine drives Unicorn
//! and rewrites `ZF`/`CF` in the Ring-1 context.

use std::collections::BTreeMap;

/// A minimal concrete machine state that gets snapshotted at each fork.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineState {
    pub regs: BTreeMap<&'static str, u64>,
    pub mem: BTreeMap<u64, u8>,
}

impl MachineState {
    pub fn snapshot(&self) -> MachineState {
        self.clone()
    }
}

/// A block in the program under forced execution.
#[derive(Debug, Clone)]
pub enum Block {
    /// Straight-line block that falls through to `next` (or halts if `None`).
    Linear { next: Option<usize> },
    /// Conditional branch: successors when the flag is not-taken / taken.
    Branch { not_taken: usize, taken: usize },
    /// A terminal leaf that "reveals" a labelled layer (e.g. a decrypted blob).
    Reveal { label: &'static str },
}

/// The program: an indexed list of blocks with a designated entry.
#[derive(Debug, Clone)]
pub struct Program {
    pub blocks: Vec<Block>,
    pub entry: usize,
}

/// Limits so loops/large trees stay finite.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_paths: usize,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_paths: 4096, max_depth: 256 }
    }
}

/// A single explored path: the block sequence and any layer it revealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    pub blocks: Vec<usize>,
    pub revealed: Option<&'static str>,
}

/// Result of forcing execution across all branches.
#[derive(Debug, Clone, Default)]
pub struct ForceReport {
    pub paths: Vec<Path>,
    /// How many times a branch was forced down both directions.
    pub forced_branches: u64,
    /// Distinct layers revealed across all paths.
    pub revealed_layers: Vec<&'static str>,
    /// True if a limit was hit (exploration truncated).
    pub truncated: bool,
}

/// Explore every root-to-leaf path, forking at each conditional branch. `state`
/// is snapshotted per fork (modelled by cloning) so the two branches cannot
/// contaminate each other.
pub fn force_execution(prog: &Program, state: &MachineState, limits: &Limits) -> ForceReport {
    let mut rep = ForceReport::default();
    let mut stack: Vec<(usize, Vec<usize>, MachineState)> =
        vec![(prog.entry, Vec::new(), state.snapshot())];

    while let Some((idx, mut trail, st)) = stack.pop() {
        if rep.paths.len() >= limits.max_paths || trail.len() >= limits.max_depth {
            rep.truncated = true;
            continue;
        }
        let Some(block) = prog.blocks.get(idx) else {
            rep.paths.push(Path { blocks: trail, revealed: None });
            continue;
        };
        trail.push(idx);
        match block {
            Block::Linear { next } => match next {
                Some(n) => stack.push((*n, trail, st)),
                None => rep.paths.push(Path { blocks: trail, revealed: None }),
            },
            Block::Branch { not_taken, taken } => {
                rep.forced_branches += 1;
                // Snapshot state and pursue BOTH successors independently.
                stack.push((*not_taken, trail.clone(), st.snapshot()));
                stack.push((*taken, trail, st.snapshot()));
            }
            Block::Reveal { label } => {
                if !rep.revealed_layers.contains(label) {
                    rep.revealed_layers.push(label);
                }
                rep.paths.push(Path { blocks: trail, revealed: Some(label) });
            }
        }
    }
    rep.revealed_layers.sort_unstable();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_isolates_branches() {
        let mut s = MachineState::default();
        s.regs.insert("rax", 1);
        let snap = s.snapshot();
        s.regs.insert("rax", 999);
        assert_eq!(snap.regs["rax"], 1); // snapshot untouched
    }

    #[test]
    fn forces_both_branches_and_reveals_hidden_layer() {
        // 0: branch -> (1 not-taken, 2 taken)
        // 1: reveal "public"      (the path a normal run takes)
        // 2: reveal "hidden_key"  (only reachable if the flag is forced)
        let prog = Program {
            entry: 0,
            blocks: vec![
                Block::Branch { not_taken: 1, taken: 2 },
                Block::Reveal { label: "public" },
                Block::Reveal { label: "hidden_key" },
            ],
        };
        let rep = force_execution(&prog, &MachineState::default(), &Limits::default());
        assert_eq!(rep.forced_branches, 1);
        assert_eq!(rep.paths.len(), 2);
        assert_eq!(rep.revealed_layers, vec!["hidden_key", "public"]);
    }

    #[test]
    fn nested_branches_enumerate_all_paths() {
        // A 2-level branch tree = 4 leaves.
        let prog = Program {
            entry: 0,
            blocks: vec![
                Block::Branch { not_taken: 1, taken: 2 },
                Block::Branch { not_taken: 3, taken: 4 },
                Block::Branch { not_taken: 5, taken: 6 },
                Block::Reveal { label: "a" },
                Block::Reveal { label: "b" },
                Block::Reveal { label: "c" },
                Block::Reveal { label: "d" },
            ],
        };
        let rep = force_execution(&prog, &MachineState::default(), &Limits::default());
        assert_eq!(rep.paths.len(), 4);
        assert_eq!(rep.forced_branches, 3);
        assert_eq!(rep.revealed_layers, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn limits_truncate_without_hanging() {
        // Self-looping branch would explode; limits keep it finite.
        let prog = Program {
            entry: 0,
            blocks: vec![Block::Branch { not_taken: 0, taken: 0 }],
        };
        let rep = force_execution(&prog, &MachineState::default(), &Limits { max_paths: 8, max_depth: 8 });
        assert!(rep.truncated);
        assert!(rep.forced_branches > 0);
    }
}
