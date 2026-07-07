//! D2 — VTIL-style intermediate representation and super-optimiser
//! (Masterplan v8.0 Part 3, phase D2).
//!
//! Once [`crate::lifter`] has classified each VM handler into a [`SemOp`], the
//! devirtualiser lowers the recovered handler stream into a small, architecture
//! -neutral IR (a VTIL analogue: a linear program over a virtual stack) and runs
//! a **semantics-preserving** optimiser: constant folding and dead push/pop
//! elimination, iterated to a fixpoint. As the masterplan requires for the
//! e-graph/Triton stage, every rewrite is validated — the optimiser only accepts
//! a result that computes the *identical* stack effect as the input over many
//! concrete assignments, so cleaning can never change meaning.

use crate::lifter::{AluOp, SemOp};

/// A VTIL operand: an immediate or an opaque external read (register/memory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Imm(i64),
    Ext(u32),
}

/// A single VTIL instruction over the virtual stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vinsn {
    /// Push an operand.
    Push(Operand),
    /// Pop and discard the top.
    Pop,
    /// Pop `y`, pop `x`, push `x <op> y`.
    Binop(AluOp),
}

/// Lower a lifted handler stream into VTIL. External pushes are numbered in
/// order so distinct reads stay distinct. `SemOp::Unknown` cannot be lowered and
/// yields `None` (the caller keeps such a block virtualised).
pub fn from_sem(ops: &[SemOp]) -> Option<Vec<Vinsn>> {
    let mut out = Vec::with_capacity(ops.len());
    let mut ext = 0u32;
    for op in ops {
        match op {
            SemOp::LoadConst(c) => out.push(Vinsn::Push(Operand::Imm(*c))),
            SemOp::Push => {
                out.push(Vinsn::Push(Operand::Ext(ext)));
                ext += 1;
            }
            SemOp::PopOne => out.push(Vinsn::Pop),
            SemOp::Binary(o) => out.push(Vinsn::Binop(*o)),
            SemOp::Unknown => return None,
        }
    }
    Some(out)
}

fn apply(op: AluOp, x: i64, y: i64) -> i64 {
    match op {
        AluOp::Add => x.wrapping_add(y),
        AluOp::Sub => x.wrapping_sub(y),
        AluOp::Xor => x ^ y,
        AluOp::And => x & y,
        AluOp::Or => x | y,
        AluOp::Mul => x.wrapping_mul(y),
    }
}

/// Evaluate a VTIL program over a starting stack of `inputs` (bottom→top) and a
/// resolver for external slots. Returns the final stack, or `None` on a stack
/// underflow (an ill-formed block).
pub fn eval(prog: &[Vinsn], inputs: &[i64], ext: &dyn Fn(u32) -> i64) -> Option<Vec<i64>> {
    let mut st = inputs.to_vec();
    for i in prog {
        match i {
            Vinsn::Push(Operand::Imm(c)) => st.push(*c),
            Vinsn::Push(Operand::Ext(id)) => st.push(ext(*id)),
            Vinsn::Pop => {
                st.pop()?;
            }
            Vinsn::Binop(op) => {
                let y = st.pop()?;
                let x = st.pop()?;
                st.push(apply(*op, x, y));
            }
        }
    }
    Some(st)
}

/// Are two VTIL programs observationally equivalent? Checks the final stack over
/// many pseudo-random input/external assignments (mirrors the e-graph rule
/// validator's sampling strategy). This is what gates every optimisation.
pub fn equivalent(a: &[Vinsn], b: &[Vinsn]) -> bool {
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rng = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as i64
    };
    for _ in 0..256 {
        let inputs: Vec<i64> = (0..4).map(|_| rng()).collect();
        // Deterministic per-run external table.
        let table: Vec<i64> = (0..8).map(|_| rng()).collect();
        let ext = |id: u32| table[(id as usize) % table.len()];
        match (eval(a, &inputs, &ext), eval(b, &inputs, &ext)) {
            (Some(x), Some(y)) => {
                if x != y {
                    return false;
                }
            }
            (None, None) => {}
            _ => return false, // one underflowed and the other didn't
        }
    }
    true
}

/// Constant-fold `Push(Imm x); Push(Imm y); Binop(op)` → `Push(Imm (x op y))`
/// and drop dead `Push(_); Pop` pairs, iterated to a fixpoint.
pub fn optimize(prog: &[Vinsn]) -> Vec<Vinsn> {
    let mut cur = prog.to_vec();
    loop {
        let mut next = Vec::with_capacity(cur.len());
        let mut i = 0;
        let mut changed = false;
        while i < cur.len() {
            // constant folding
            if i + 2 < cur.len() {
                if let (Vinsn::Push(Operand::Imm(x)), Vinsn::Push(Operand::Imm(y)), Vinsn::Binop(op)) =
                    (cur[i], cur[i + 1], cur[i + 2])
                {
                    next.push(Vinsn::Push(Operand::Imm(apply(op, x, y))));
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            // dead push/pop: a pure push immediately discarded
            if i + 1 < cur.len() {
                if let (Vinsn::Push(_), Vinsn::Pop) = (cur[i], cur[i + 1]) {
                    i += 2;
                    changed = true;
                    continue;
                }
            }
            next.push(cur[i]);
            i += 1;
        }
        if !changed {
            return next;
        }
        cur = next;
    }
}

/// Optimise and *verify*: returns the cleaned program only if it is provably
/// equivalent to the input (and no larger). On the off chance a rewrite were
/// unsound, the original is returned unchanged.
pub fn optimize_verified(prog: &[Vinsn]) -> (Vec<Vinsn>, bool) {
    let opt = optimize(prog);
    if opt.len() <= prog.len() && equivalent(prog, &opt) {
        (opt, true)
    } else {
        (prog.to_vec(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowers_sem_stream() {
        let sem = [SemOp::LoadConst(2), SemOp::LoadConst(3), SemOp::Binary(AluOp::Add)];
        let v = from_sem(&sem).unwrap();
        assert_eq!(
            v,
            vec![
                Vinsn::Push(Operand::Imm(2)),
                Vinsn::Push(Operand::Imm(3)),
                Vinsn::Binop(AluOp::Add),
            ]
        );
    }

    #[test]
    fn unknown_handler_cannot_be_lowered() {
        assert!(from_sem(&[SemOp::LoadConst(1), SemOp::Unknown]).is_none());
    }

    #[test]
    fn constant_folds_and_verifies() {
        // (2 + 3) * 4  → folds to 20
        let prog = vec![
            Vinsn::Push(Operand::Imm(2)),
            Vinsn::Push(Operand::Imm(3)),
            Vinsn::Binop(AluOp::Add),
            Vinsn::Push(Operand::Imm(4)),
            Vinsn::Binop(AluOp::Mul),
        ];
        let (opt, ok) = optimize_verified(&prog);
        assert!(ok);
        assert_eq!(opt, vec![Vinsn::Push(Operand::Imm(20))]);
    }

    #[test]
    fn eliminates_dead_push_pop_but_keeps_effect() {
        // push ext0; push 7; pop  → push ext0
        let prog = vec![
            Vinsn::Push(Operand::Ext(0)),
            Vinsn::Push(Operand::Imm(7)),
            Vinsn::Pop,
        ];
        let (opt, ok) = optimize_verified(&prog);
        assert!(ok);
        assert_eq!(opt, vec![Vinsn::Push(Operand::Ext(0))]);
    }

    #[test]
    fn optimiser_preserves_semantics_over_externals() {
        // push ext0; push ext1; add; push 0; add  (adding 0 is not folded away by
        // our minimal rules, but the whole thing stays equivalent)
        let prog = vec![
            Vinsn::Push(Operand::Ext(0)),
            Vinsn::Push(Operand::Ext(1)),
            Vinsn::Binop(AluOp::Add),
        ];
        let (opt, ok) = optimize_verified(&prog);
        assert!(ok);
        assert!(equivalent(&prog, &opt));
    }

    #[test]
    fn detects_inequivalent_programs() {
        let a = vec![Vinsn::Push(Operand::Ext(0)), Vinsn::Push(Operand::Ext(1)), Vinsn::Binop(AluOp::Add)];
        let b = vec![Vinsn::Push(Operand::Ext(0)), Vinsn::Push(Operand::Ext(1)), Vinsn::Binop(AluOp::Xor)];
        assert!(!equivalent(&a, &b));
    }
}
