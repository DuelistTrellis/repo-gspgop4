//! Clean-CIL regeneration from a recovered CFG (Singularity Sandbox v11 §Step 6
//! "regeneration"; Masterplan v8 Part 3, phase D2 tail).
//!
//! After [`crate::cff::unflatten_verified`] turns a flattened dispatcher back
//! into a structured [`RecoveredCfg`] whose blocks carry VTIL
//! [`Vinsn`](analysis_core::vtil::Vinsn) bodies, the last step of the pipeline
//! is to *emit readable, valid CIL* for the recovered method — the observable
//! "clean code" the whole platform is aimed at, for **any** protector (the
//! input is already protector-agnostic verified semantics, not signatures).
//!
//! The lowering is deliberately literal so it stays trivially faithful:
//! * `Push(Imm n)`   → `ldc.i4 n` (or `ldc.i8` when `n` doesn't fit i32)
//! * `Push(Ext id)`  → `ldarg id`  (opaque external reads model as arguments)
//! * `Binop(op)`     → `add|sub|mul|xor|and|or`
//! * `Pop`           → `pop`
//! * edge `Halt`     → `ret`
//! * edge `Goto(s)`  → `br Ls`   (elided when `s` is the next block laid out)
//! * edge `Branch`   → `dup; brtrue L_nz; br L_z` — `dup` preserves the branch
//!   condition on the stack, matching the *peek* semantics of the CFF
//!   interpreter exactly, so the emission is bit-for-bit observationally equal.
//!
//! As everywhere else, emission is gated: [`emit_verified`] only returns the
//! CIL when a concrete CIL evaluator reproduces the recovered CFG's result over
//! many random external assignments; otherwise it reports `verified = false`
//! (the CIL is still emitted for inspection, never silently trusted).

use crate::cff::{Edge, RecoveredCfg};
use analysis_core::lifter::AluOp;
use analysis_core::vtil::{Operand, Vinsn};
use std::collections::HashMap;

/// One decoded clean-CIL instruction. Branch targets are block *states* (later
/// rendered as `L<state>` labels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cil {
    LdcI4(i32),
    LdcI8(i64),
    Ldarg(u32),
    Add,
    Sub,
    Mul,
    Xor,
    And,
    Or,
    Pop,
    Dup,
    Ret,
    Br(u32),
    BrTrue(u32),
    /// Label anchor for an empty block (renders as `nop`).
    Nop,
}

impl Cil {
    /// Render this instruction as ILAsm text (targets as `L<state>`).
    fn render(&self) -> String {
        match self {
            Cil::LdcI4(n) => format!("ldc.i4 {n}"),
            Cil::LdcI8(n) => format!("ldc.i8 {n}"),
            Cil::Ldarg(i) => format!("ldarg {i}"),
            Cil::Add => "add".into(),
            Cil::Sub => "sub".into(),
            Cil::Mul => "mul".into(),
            Cil::Xor => "xor".into(),
            Cil::And => "and".into(),
            Cil::Or => "or".into(),
            Cil::Pop => "pop".into(),
            Cil::Dup => "dup".into(),
            Cil::Ret => "ret".into(),
            Cil::Br(s) => format!("br L{s}"),
            Cil::BrTrue(s) => format!("brtrue L{s}"),
            Cil::Nop => "nop".into(),
        }
    }
}

impl Cil {
    /// Encode this instruction into the language-neutral re-emit contract shared
    /// with the C# [`Reemitter`](../../../dotnet/IlDumper/Reemitter.cs): a flat
    /// `{ "op": <mnemonic>, "arg"?: <i64>, "target"?: <label state> }` object.
    /// The mnemonics match ILAsm so the C# side maps them 1:1 onto
    /// `AsmResolver`'s `CilOpCodes`.
    fn to_ir(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Cil::LdcI4(n) => json!({ "op": "ldc.i4", "arg": n }),
            Cil::LdcI8(n) => json!({ "op": "ldc.i8", "arg": n }),
            Cil::Ldarg(i) => json!({ "op": "ldarg", "arg": i }),
            Cil::Add => json!({ "op": "add" }),
            Cil::Sub => json!({ "op": "sub" }),
            Cil::Mul => json!({ "op": "mul" }),
            Cil::Xor => json!({ "op": "xor" }),
            Cil::And => json!({ "op": "and" }),
            Cil::Or => json!({ "op": "or" }),
            Cil::Pop => json!({ "op": "pop" }),
            Cil::Dup => json!({ "op": "dup" }),
            Cil::Ret => json!({ "op": "ret" }),
            Cil::Br(s) => json!({ "op": "br", "target": s }),
            Cil::BrTrue(s) => json!({ "op": "brtrue", "target": s }),
            Cil::Nop => json!({ "op": "nop" }),
        }
    }
}

/// A regenerated clean method: labelled straight-line CIL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanMethod {
    /// The block state each label marks, in layout order.
    pub layout: Vec<u32>,
    /// `(label_state_at_this_index_or_none, instruction)` in emission order.
    pub code: Vec<(Option<u32>, Cil)>,
}

impl CleanMethod {
    /// Render as ILAsm-style text with `L<state>:` labels.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (label, ins) in &self.code {
            if let Some(s) = label {
                out.push_str(&format!("L{s}:\n"));
            }
            out.push_str("  ");
            out.push_str(&ins.render());
            out.push('\n');
        }
        out
    }

    /// Number of emitted instructions (a cheap size metric for the report).
    pub fn len(&self) -> usize {
        self.code.len()
    }

    pub fn is_empty(&self) -> bool {
        self.code.is_empty()
    }

    /// Encode the whole method as the re-emit contract: a `code` array of
    /// per-instruction objects, each optionally carrying a `label` (the block
    /// state it anchors, rendered as `L<state>` and referenced by `target`).
    /// The C# [`Reemitter`](../../../dotnet/IlDumper/Reemitter.cs) consumes this
    /// to rewrite a live method body via `AsmResolver`.
    pub fn to_ir(&self) -> serde_json::Value {
        let code: Vec<serde_json::Value> = self
            .code
            .iter()
            .map(|(label, ins)| {
                let mut obj = ins.to_ir();
                if let (Some(state), Some(map)) = (label, obj.as_object_mut()) {
                    map.insert("label".into(), serde_json::json!(state));
                }
                obj
            })
            .collect();
        serde_json::json!({ "code": code })
    }
}

/// Build the top-level re-emit document handed to the C# re-emitter:
/// `{ "methods": [ { "token", "name", "code": [...] }, ... ] }`. Each entry
/// binds a recovered [`CleanMethod`] to the metadata token of the target method
/// whose body it should replace (and a human name for logs). Only methods whose
/// CIL was verified should be handed over as `verified`; unverified ones may
/// still be included for inspection with `"verified": false`.
pub fn reemit_document(methods: &[ReemitMethod]) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = methods
        .iter()
        .map(|m| {
            let mut doc = m.method.to_ir();
            if let Some(map) = doc.as_object_mut() {
                map.insert("token".into(), serde_json::json!(m.token));
                map.insert("name".into(), serde_json::json!(m.name));
                map.insert("verified".into(), serde_json::json!(m.verified));
            }
            doc
        })
        .collect();
    serde_json::json!({ "methods": entries })
}

/// One method to re-emit: the recovered clean CIL plus the target it rewrites.
#[derive(Debug, Clone)]
pub struct ReemitMethod<'a> {
    /// Metadata token (e.g. `0x06000001`) of the target method definition.
    pub token: u32,
    /// Human-readable method name (diagnostics only).
    pub name: String,
    /// The recovered clean CIL body.
    pub method: &'a CleanMethod,
    /// Whether the CIL was proven equivalent to the recovered CFG.
    pub verified: bool,
}

fn lower_body(body: &[Vinsn], out: &mut Vec<Cil>) {
    for v in body {
        match v {
            Vinsn::Push(Operand::Imm(n)) => {
                if let Ok(small) = i32::try_from(*n) {
                    out.push(Cil::LdcI4(small));
                } else {
                    out.push(Cil::LdcI8(*n));
                }
            }
            Vinsn::Push(Operand::Ext(id)) => out.push(Cil::Ldarg(*id)),
            Vinsn::Pop => out.push(Cil::Pop),
            Vinsn::Binop(op) => out.push(match op {
                AluOp::Add => Cil::Add,
                AluOp::Sub => Cil::Sub,
                AluOp::Mul => Cil::Mul,
                AluOp::Xor => Cil::Xor,
                AluOp::And => Cil::And,
                AluOp::Or => Cil::Or,
            }),
        }
    }
}

/// Order blocks for layout: entry first, then the rest by ascending state so
/// the output is deterministic.
fn layout_order(cfg: &RecoveredCfg) -> Vec<u32> {
    let mut states: Vec<u32> = cfg.blocks.iter().map(|b| b.state).collect();
    states.sort_unstable();
    states.dedup();
    let mut order = Vec::with_capacity(states.len());
    if states.contains(&cfg.entry) {
        order.push(cfg.entry);
    }
    for s in states {
        if s != cfg.entry {
            order.push(s);
        }
    }
    order
}

/// Emit clean CIL for a recovered CFG (no verification — see [`emit_verified`]).
pub fn emit(cfg: &RecoveredCfg) -> CleanMethod {
    let order = layout_order(cfg);
    let by_state: HashMap<u32, &crate::cff::Block> =
        cfg.blocks.iter().map(|b| (b.state, b)).collect();
    let mut code: Vec<(Option<u32>, Cil)> = Vec::new();

    for (i, state) in order.iter().enumerate() {
        let Some(blk) = by_state.get(state) else { continue };
        let next_state = order.get(i + 1).copied();

        // Body of this block, tagging the first emitted instruction with the label.
        let mut body_cil = Vec::new();
        lower_body(&blk.body, &mut body_cil);

        // Edge terminator.
        let mut term: Vec<Cil> = Vec::new();
        match &blk.edge {
            Edge::Halt => term.push(Cil::Ret),
            Edge::Goto(s) => {
                if next_state != Some(*s) {
                    term.push(Cil::Br(*s));
                }
            }
            Edge::Branch { if_nz, if_z } => {
                term.push(Cil::Dup);
                term.push(Cil::BrTrue(*if_nz));
                if next_state != Some(*if_z) {
                    term.push(Cil::Br(*if_z));
                }
            }
        }

        // Assemble this block's instructions; a block that would emit nothing
        // (empty body + elided fallthrough Goto) keeps a `nop` label anchor so
        // it stays a valid branch target.
        let mut insns: Vec<Cil> = body_cil;
        insns.extend(term);
        if insns.is_empty() {
            insns.push(Cil::Nop);
        }
        for (j, c) in insns.into_iter().enumerate() {
            let label = if j == 0 { Some(*state) } else { None };
            code.push((label, c));
        }
    }

    CleanMethod { layout: order, code }
}

/// A concrete evaluator for emitted CIL, used only to *verify* the emission
/// against the CFF interpreter. Returns the final stack, or `None` on underflow
/// / missing label / step budget.
fn eval_cil(m: &CleanMethod, inputs: &[i64], ext: &dyn Fn(u32) -> i64) -> Option<Vec<i64>> {
    // Label → instruction index.
    let mut labels: HashMap<u32, usize> = HashMap::new();
    for (i, (label, _)) in m.code.iter().enumerate() {
        if let Some(s) = label {
            labels.insert(*s, i);
        }
    }
    let mut st = inputs.to_vec();
    let mut ip = 0usize;
    for _ in 0..100_000 {
        let Some((_, ins)) = m.code.get(ip) else { return Some(st) };
        ip += 1;
        match ins {
            Cil::LdcI4(n) => st.push(*n as i64),
            Cil::LdcI8(n) => st.push(*n),
            Cil::Ldarg(id) => st.push(ext(*id)),
            Cil::Add => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x.wrapping_add(y));
            }
            Cil::Sub => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x.wrapping_sub(y));
            }
            Cil::Mul => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x.wrapping_mul(y));
            }
            Cil::Xor => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x ^ y);
            }
            Cil::And => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x & y);
            }
            Cil::Or => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(x | y);
            }
            Cil::Pop => {
                st.pop()?;
            }
            Cil::Dup => {
                let t = *st.last()?;
                st.push(t);
            }
            Cil::Nop => {}
            Cil::Ret => return Some(st),
            Cil::Br(s) => ip = *labels.get(s)?,
            Cil::BrTrue(s) => {
                let c = st.pop()?;
                if c != 0 {
                    ip = *labels.get(s)?;
                }
            }
        }
    }
    None
}

/// Result of a verified clean-CIL emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitResult {
    pub method: CleanMethod,
    /// True if the emitted CIL reproduces the recovered CFG over sampling.
    pub verified: bool,
}

/// Emit clean CIL and verify it against the recovered CFG's own interpreter
/// over random external assignments. The `Branch`/`dup` lowering makes the two
/// stacks identical, so a mismatch signals a real emission bug.
pub fn emit_verified(cfg: &RecoveredCfg) -> EmitResult {
    let method = emit(cfg);
    let mut s: u64 = 0x243F_6A88_85A3_08D3;
    let mut rng = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as i64
    };
    let mut verified = true;
    for _ in 0..256 {
        let inputs: Vec<i64> = (0..3).map(|_| rng()).collect();
        let table: Vec<i64> = (0..8).map(|_| rng()).collect();
        let ext = |id: u32| table[(id as usize) % table.len()];
        match (crate::cff::run_cfg(cfg, &inputs, &ext), eval_cil(&method, &inputs, &ext)) {
            (Some(a), Some(b)) if a == b => {}
            (None, None) => {}
            _ => {
                verified = false;
                break;
            }
        }
    }
    EmitResult { method, verified }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cff::{unflatten_verified, Block, FlatFunction};

    fn push_imm(c: i64) -> Vinsn {
        Vinsn::Push(Operand::Imm(c))
    }
    fn push_ext(id: u32) -> Vinsn {
        Vinsn::Push(Operand::Ext(id))
    }

    #[test]
    fn emits_and_verifies_linear() {
        // ext0 + ext1 + 1, flattened out of order.
        let f = FlatFunction {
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
            ],
        };
        let cfg = unflatten_verified(&f).cfg;
        let r = emit_verified(&cfg);
        assert!(r.verified);
        let text = r.method.render();
        assert!(text.contains("ldarg 0"));
        assert!(text.contains("add"));
        assert!(text.trim_end().ends_with("ret"));
    }

    #[test]
    fn emits_and_verifies_branch() {
        let f = FlatFunction {
            entry: 0,
            blocks: vec![
                Block {
                    state: 0,
                    body: vec![push_ext(0)],
                    edge: Edge::Branch { if_nz: 1, if_z: 2 },
                },
                Block { state: 1, body: vec![push_imm(100)], edge: Edge::Goto(3) },
                Block { state: 2, body: vec![push_imm(200)], edge: Edge::Goto(3) },
                Block { state: 3, body: vec![], edge: Edge::Halt },
            ],
        };
        let cfg = unflatten_verified(&f).cfg;
        let r = emit_verified(&cfg);
        assert!(r.verified);
        let text = r.method.render();
        assert!(text.contains("brtrue L1"));
        assert!(text.contains("dup"));
    }

    #[test]
    fn ldc_i8_for_large_constants() {
        let cfg = RecoveredCfg {
            entry: 0,
            blocks: vec![Block {
                state: 0,
                body: vec![push_imm(i64::from(i32::MAX) + 1)],
                edge: Edge::Halt,
            }],
        };
        let r = emit_verified(&cfg);
        assert!(r.verified);
        assert!(r.method.render().contains("ldc.i8"));
    }

    #[test]
    fn ir_document_shape_matches_reemit_contract() {
        // a + b + 1, so we can eyeball the emitted opcodes/labels.
        let cfg = RecoveredCfg {
            entry: 0,
            blocks: vec![Block {
                state: 0,
                body: vec![
                    push_ext(0),
                    push_ext(1),
                    Vinsn::Binop(AluOp::Add),
                    push_imm(1),
                    Vinsn::Binop(AluOp::Add),
                ],
                edge: Edge::Halt,
            }],
        };
        let r = emit_verified(&cfg);
        assert!(r.verified);
        let doc = reemit_document(&[ReemitMethod {
            token: 0x0600_0001,
            name: "Calc".into(),
            method: &r.method,
            verified: r.verified,
        }]);

        let methods = doc["methods"].as_array().expect("methods array");
        assert_eq!(methods.len(), 1);
        let m = &methods[0];
        assert_eq!(m["token"], 0x0600_0001u32);
        assert_eq!(m["name"], "Calc");
        assert_eq!(m["verified"], true);

        let code = m["code"].as_array().expect("code array");
        // First instruction carries the entry label; ops are ILAsm mnemonics.
        assert_eq!(code[0]["label"], 0);
        assert_eq!(code[0]["op"], "ldarg");
        assert_eq!(code[0]["arg"], 0);
        let ops: Vec<&str> = code.iter().map(|c| c["op"].as_str().unwrap()).collect();
        assert_eq!(ops, ["ldarg", "ldarg", "add", "ldc.i4", "add", "ret"]);
    }

    #[test]
    fn label_and_render_shape() {
        let cfg = RecoveredCfg {
            entry: 0,
            blocks: vec![Block {
                state: 0,
                body: vec![push_ext(0), push_ext(1), Vinsn::Binop(AluOp::Xor)],
                edge: Edge::Halt,
            }],
        };
        let m = emit(&cfg);
        assert_eq!(m.code[0].0, Some(0)); // first instr carries the entry label
        assert!(m.render().starts_with("L0:"));
    }
}
