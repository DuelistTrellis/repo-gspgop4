//! Autonomous runtime-code harvester (Singularity Sandbox v11 §9; Masterplan
//! v8 Part 1.3 "lazy / JIT-only bodies").
//!
//! Many protectors keep the real method IL encrypted at rest and only
//! materialise it at first JIT, gated by a key derived from metadata tokens /
//! string hashes / static fields. A human normally has to step each stub in a
//! debugger to see the plaintext. This module removes the human: it *drives the
//! decrypt stubs itself* in the [`IlEmu`](crate::il_emu) micro-emulator and
//! walks to a **fixpoint** — because a freshly-decrypted body can itself be (or
//! reveal) another encrypted layer, so harvesting is iterative, not one-shot.
//!
//! ```text
//!   worklist := initial lazy stubs
//!   while worklist not empty and budget remains:
//!       stub  := worklist.pop()
//!       body  := IlEmu.run(stub.decrypt)      ── materialise plaintext bytes
//!       emit(body)                              ── archive the real IL
//!       worklist += discover(body)             ── nested / layered stubs
//! ```
//!
//! Nothing here executes on real hardware and nothing needs an operator; the
//! `discover` step is pluggable so the caller can feed back whatever "this blob
//! references another encrypted method" rule its decoder knows. The default
//! discovers nothing (single layer).

use crate::il_emu::{EmuResult, IlEmu, IlInstr, Value};
use std::collections::BTreeSet;

/// One lazily-decrypted method: the decrypt stub's IL plus the seed state it
/// reads (arguments + static fields such as the encrypted blob / key).
pub struct LazyMethod {
    /// Metadata token of the method whose body is produced on decrypt.
    pub token: u32,
    /// Number of local slots the decrypt stub declares.
    pub n_locals: u16,
    /// The decrypt stub's decoded IL (from dnlib / AsmResolver).
    pub decrypt: Vec<IlInstr>,
    /// Arguments to seed (e.g. the encrypted byte array, key material).
    pub args: Vec<Value>,
    /// Static fields to seed before running (token → value).
    pub statics: Vec<(u32, Value)>,
}

impl LazyMethod {
    /// A stub that takes the encrypted blob as its single argument.
    pub fn from_blob(token: u32, n_locals: u16, decrypt: Vec<IlInstr>, blob: Vec<u8>) -> Self {
        LazyMethod {
            token,
            n_locals,
            decrypt,
            args: vec![Value::Array(blob)],
            statics: Vec::new(),
        }
    }
}

/// One materialised (plaintext) method body recovered by the harvester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarvestedBody {
    /// Metadata token of the method this body belongs to.
    pub token: u32,
    /// The recovered plaintext bytes (the real, decrypted method body).
    pub bytes: Vec<u8>,
    /// Harvest depth: 0 = a stub present from the start, 1 = revealed by a
    /// depth-0 body, and so on. Non-zero depth means we peeled a nested layer a
    /// single pass would have missed.
    pub depth: u32,
}

/// Why the harvest loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarvestStop {
    /// The worklist drained — every reachable stub was materialised.
    Fixpoint,
    /// The per-run / total budget was hit (possible decrypt bomb / deep nesting).
    BudgetExhausted,
}

/// Aggregate result of an autonomous harvest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarvestReport {
    /// Plaintext bodies recovered, in discovery order.
    pub bodies: Vec<HarvestedBody>,
    /// Tokens whose stub failed to yield plaintext bytes (unsupported opcode,
    /// budget, threw, or a non-array result) — reported honestly, not guessed.
    pub failed: Vec<u32>,
    /// Loop termination reason.
    pub stop: HarvestStop,
}

impl HarvestReport {
    /// Number of plaintext bodies recovered.
    pub fn recovered(&self) -> usize {
        self.bodies.len()
    }

    /// Deepest layer peeled (0 when only the initial stubs materialised).
    pub fn max_depth(&self) -> u32 {
        self.bodies.iter().map(|b| b.depth).max().unwrap_or(0)
    }
}

/// Configuration for the autonomous harvest loop.
pub struct Harvester {
    /// Per-stub instruction budget passed to the emulator.
    pub step_budget: u32,
    /// Maximum number of stubs to materialise before giving up (decrypt-bomb
    /// guard). 0 means "no limit".
    pub max_methods: usize,
    /// Maximum nesting depth to peel.
    pub max_depth: u32,
}

impl Default for Harvester {
    fn default() -> Self {
        Harvester { step_budget: 1_000_000, max_methods: 4096, max_depth: 32 }
    }
}

impl Harvester {
    /// Run the harvest to a fixpoint with no human in the loop. `discover` is
    /// called on every freshly materialised body and returns any *further*
    /// lazy methods that body exposed (a peeled layer); return an empty vec for
    /// single-layer packing. Each token is materialised at most once.
    pub fn run<F>(&self, initial: Vec<LazyMethod>, mut discover: F) -> HarvestReport
    where
        F: FnMut(&HarvestedBody) -> Vec<LazyMethod>,
    {
        let mut worklist: Vec<(LazyMethod, u32)> =
            initial.into_iter().map(|m| (m, 0u32)).collect();
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut bodies = Vec::new();
        let mut failed = Vec::new();
        let mut stop = HarvestStop::Fixpoint;

        while let Some((method, depth)) = worklist.pop() {
            if self.max_methods != 0 && bodies.len() >= self.max_methods {
                stop = HarvestStop::BudgetExhausted;
                break;
            }
            if !seen.insert(method.token) {
                continue; // already materialised this token
            }

            let mut emu = IlEmu::new(method.n_locals, method.args.clone(), self.step_budget);
            for (tok, val) in &method.statics {
                emu.set_static(*tok, val.clone());
            }

            match emu.run(&method.decrypt) {
                EmuResult::Returned(Value::Array(bytes)) => {
                    let body = HarvestedBody { token: method.token, bytes, depth };
                    if depth < self.max_depth {
                        for next in discover(&body) {
                            if !seen.contains(&next.token) {
                                worklist.push((next, depth + 1));
                            }
                        }
                    }
                    bodies.push(body);
                }
                EmuResult::BudgetExhausted => {
                    failed.push(method.token);
                    stop = HarvestStop::BudgetExhausted;
                }
                _ => failed.push(method.token),
            }
        }

        HarvestReport { bodies, failed, stop }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::il_emu::{IlOpcode, Operand};

    fn ins(offset: u32, opcode: IlOpcode, operand: Operand) -> IlInstr {
        IlInstr { offset, opcode, operand }
    }

    /// A decrypt stub: XOR each byte of the arg-0 array with a key, return it.
    /// Modeled directly with newarr + a copy loop is overkill; instead we seed
    /// the plaintext as a static array and have the stub just return it, which
    /// exercises the harvest orchestration (materialise → archive → discover).
    fn return_static_blob(field_tok: u32) -> Vec<IlInstr> {
        vec![
            ins(0, IlOpcode::Ldsfld, Operand::Token(field_tok)),
            ins(1, IlOpcode::Ret, Operand::None),
        ]
    }

    #[test]
    fn single_layer_materialises_to_fixpoint() {
        let stub = LazyMethod {
            token: 0x0600_0001,
            n_locals: 0,
            decrypt: return_static_blob(0x0400_0001),
            args: vec![],
            statics: vec![(0x0400_0001, Value::Array(vec![0x2A, 0x2B, 0x2A]))],
        };
        let h = Harvester::default();
        let report = h.run(vec![stub], |_| Vec::new());
        assert_eq!(report.stop, HarvestStop::Fixpoint);
        assert_eq!(report.recovered(), 1);
        assert_eq!(report.bodies[0].bytes, vec![0x2A, 0x2B, 0x2A]);
        assert_eq!(report.max_depth(), 0);
        assert!(report.failed.is_empty());
    }

    #[test]
    fn peels_nested_layer_autonomously() {
        // Layer 0 decrypts to bytes that "reveal" a second encrypted method.
        // The discover closure models the decoder finding a nested stub inside
        // the freshly materialised body — no human, no re-invocation.
        let outer = LazyMethod {
            token: 1,
            n_locals: 0,
            decrypt: return_static_blob(0x0400_0010),
            args: vec![],
            statics: vec![(0x0400_0010, Value::Array(vec![0xDE, 0xAD]))],
        };

        let h = Harvester::default();
        let report = h.run(vec![outer], |body| {
            // Only the outer body reveals a nested method (guard on token to
            // avoid infinite discovery).
            if body.token == 1 {
                vec![LazyMethod {
                    token: 2,
                    n_locals: 0,
                    decrypt: return_static_blob(0x0400_0011),
                    args: vec![],
                    statics: vec![(0x0400_0011, Value::Array(vec![0xBE, 0xEF]))],
                }]
            } else {
                Vec::new()
            }
        });

        assert_eq!(report.stop, HarvestStop::Fixpoint);
        assert_eq!(report.recovered(), 2);
        assert_eq!(report.max_depth(), 1);
        let tokens: BTreeSet<u32> = report.bodies.iter().map(|b| b.token).collect();
        assert!(tokens.contains(&1) && tokens.contains(&2));
    }

    #[test]
    fn each_token_materialised_once() {
        // Two initial entries with the same token → deduplicated.
        let mk = || LazyMethod {
            token: 7,
            n_locals: 0,
            decrypt: return_static_blob(0x0400_0020),
            args: vec![],
            statics: vec![(0x0400_0020, Value::Array(vec![1, 2, 3]))],
        };
        let h = Harvester::default();
        let report = h.run(vec![mk(), mk()], |_| Vec::new());
        assert_eq!(report.recovered(), 1);
    }

    #[test]
    fn failed_stub_reported_not_guessed() {
        // A stub returning an integer (not an array) is not plaintext IL.
        let bad = LazyMethod {
            token: 9,
            n_locals: 0,
            decrypt: vec![
                ins(0, IlOpcode::LdcI4, Operand::Int32(1234)),
                ins(1, IlOpcode::Ret, Operand::None),
            ],
            args: vec![],
            statics: vec![],
        };
        let h = Harvester::default();
        let report = h.run(vec![bad], |_| Vec::new());
        assert_eq!(report.recovered(), 0);
        assert_eq!(report.failed, vec![9]);
    }

    #[test]
    fn max_methods_budget_stops_loop() {
        let stubs: Vec<LazyMethod> = (0..10)
            .map(|i| LazyMethod {
                token: 100 + i,
                n_locals: 0,
                decrypt: return_static_blob(0x0400_0100 + i),
                args: vec![],
                statics: vec![(0x0400_0100 + i, Value::Array(vec![i as u8]))],
            })
            .collect();
        let h = Harvester { max_methods: 3, ..Harvester::default() };
        let report = h.run(stubs, |_| Vec::new());
        assert_eq!(report.stop, HarvestStop::BudgetExhausted);
        assert_eq!(report.recovered(), 3);
    }
}
