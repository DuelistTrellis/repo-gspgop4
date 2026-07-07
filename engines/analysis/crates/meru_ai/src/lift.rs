//! Lift verified handler S-expressions into VTIL stack code (Singularity Sandbox
//! v11 §Step 5; Masterplan v8 Part 3, phase D2 bridge).
//!
//! [`crate::handler_synth`] recovers each unknown-VM handler as a *verified*
//! S-expression over the operand variables (e.g. `(+ a b)`, `(^ (& a b) (| a
//! b))`). To feed those into the [`analysis_core::vtil`] optimiser and the
//! [`crate::cff`] unflattener, we compile the S-expression into a linear
//! [`Vinsn`] stack program: operand variables become ordered external reads
//! (`a → Ext(0)`, `b → Ext(1)`, …) and immediates become `Push(Imm)`.
//!
//! Operations outside VTIL's ALU set (shifts `<<` / `>>`) cannot be lowered and
//! yield `None`, so such a handler stays virtualised rather than being lowered
//! incorrectly. [`lift_verified`] additionally cross-checks the lowered program
//! against `meru_mba`'s own evaluator over random assignments, so a lowering is
//! only accepted when both engines agree — the same soundness gate used
//! everywhere else in the platform.

use analysis_core::lifter::AluOp;
use analysis_core::vtil::{eval, Operand, Vinsn};
use std::collections::BTreeMap;

/// Map an S-expression operator to a VTIL ALU op, if representable.
fn alu_of(op: &str) -> Option<AluOp> {
    Some(match op {
        "+" => AluOp::Add,
        "-" => AluOp::Sub,
        "*" => AluOp::Mul,
        "^" => AluOp::Xor,
        "&" => AluOp::And,
        "|" => AluOp::Or,
        _ => return None, // shifts and anything else stay virtualised
    })
}

/// Split an S-expression into parenthesis / atom tokens.
fn tokenize(s: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | ')' => {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
                toks.push(c.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

/// The ordered variable → external-slot assignment produced by a lift.
pub type VarSlots = BTreeMap<String, u32>;

struct Parser<'a> {
    toks: &'a [String],
    pos: usize,
    out: Vec<Vinsn>,
    vars: VarSlots,
    next_slot: u32,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }
    fn bump(&mut self) -> Option<&str> {
        let t = self.toks.get(self.pos).map(|s| s.as_str());
        self.pos += 1;
        t
    }

    /// Assign (or reuse) an external slot for a variable, `a`=0, `b`=1 canonical.
    fn slot_for(&mut self, name: &str) -> u32 {
        if let Some(id) = self.vars.get(name) {
            return *id;
        }
        let id = match name {
            "a" => 0,
            "b" => 1,
            _ => {
                // Never collide with the canonical a/b slots.
                let s = self.next_slot.max(2);
                self.next_slot = s + 1;
                s
            }
        };
        self.vars.insert(name.to_string(), id);
        id
    }

    /// Emit code that leaves the value of one expression on top of the stack.
    fn expr(&mut self) -> Option<()> {
        match self.peek()? {
            "(" => {
                self.bump(); // (
                let op = self.bump()?.to_string();
                let alu = alu_of(&op)?;
                self.expr()?; // left operand
                self.expr()?; // right operand
                if self.bump()? != ")" {
                    return None;
                }
                self.out.push(Vinsn::Binop(alu));
                Some(())
            }
            ")" => None,
            atom => {
                let atom = atom.to_string();
                self.bump();
                if let Ok(n) = atom.parse::<i64>() {
                    self.out.push(Vinsn::Push(Operand::Imm(n)));
                } else {
                    let id = self.slot_for(&atom);
                    self.out.push(Vinsn::Push(Operand::Ext(id)));
                }
                Some(())
            }
        }
    }
}

/// Lower a handler S-expression into a VTIL stack program plus the variable →
/// external-slot map. Returns `None` on a parse error or an unrepresentable
/// operator (e.g. a shift).
pub fn lift_sexpr(sexpr: &str) -> Option<(Vec<Vinsn>, VarSlots)> {
    let toks = tokenize(sexpr);
    if toks.is_empty() {
        return None;
    }
    let mut p = Parser { toks: &toks, pos: 0, out: Vec::new(), vars: VarSlots::new(), next_slot: 2 };
    p.expr()?;
    if p.pos != p.toks.len() {
        return None; // trailing junk
    }
    Some((p.out, p.vars))
}

/// Lift and *verify*: the lowered program is accepted only if it agrees with
/// `meru_mba`'s evaluator of the original S-expression over many random operand
/// assignments. Returns `None` if it cannot be lowered or fails verification.
pub fn lift_verified(sexpr: &str) -> Option<(Vec<Vinsn>, VarSlots)> {
    let (prog, vars) = lift_sexpr(sexpr)?;
    let mut s: u64 = 0x2545_F491_4F6C_DD1D;
    let mut rng = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as i64
    };
    // slot → var name for the ext resolver.
    let slot_to_var: BTreeMap<u32, String> = vars.iter().map(|(k, v)| (*v, k.clone())).collect();
    for _ in 0..256 {
        let assign: BTreeMap<String, i64> =
            vars.keys().map(|k| (k.clone(), rng())).collect();
        let ext = |id: u32| assign.get(slot_to_var.get(&id).map(|s| s.as_str()).unwrap_or("")).copied().unwrap_or(0);
        let vtil_out = eval(&prog, &[], &ext)?;
        let vtil_top = *vtil_out.last()?;
        match meru_mba::eval(sexpr, &assign) {
            Ok(mba) if mba == vtil_top => {}
            _ => return None,
        }
    }
    Some((prog, vars))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifts_simple_add() {
        let (prog, vars) = lift_verified("(+ a b)").unwrap();
        assert_eq!(vars.get("a"), Some(&0));
        assert_eq!(vars.get("b"), Some(&1));
        assert_eq!(
            prog,
            vec![
                Vinsn::Push(Operand::Ext(0)),
                Vinsn::Push(Operand::Ext(1)),
                Vinsn::Binop(AluOp::Add),
            ]
        );
    }

    #[test]
    fn lifts_nested_mba_and_verifies() {
        // (a & b) ^ (a | b)  ==  a ^ b, but we lower it literally and verify.
        let (prog, _) = lift_verified("(^ (& a b) (| a b))").unwrap();
        // 3 pushes for the two sub-exprs' operands + 2 inner binops + 1 outer.
        assert_eq!(prog.iter().filter(|v| matches!(v, Vinsn::Binop(_))).count(), 3);
    }

    #[test]
    fn lifts_immediate() {
        let (prog, vars) = lift_verified("(- a 0)").unwrap();
        assert!(vars.contains_key("a"));
        assert!(prog.contains(&Vinsn::Push(Operand::Imm(0))));
    }

    #[test]
    fn shift_is_not_lowerable() {
        assert!(lift_sexpr("(<< a b)").is_none());
        assert!(lift_sexpr("(>> a b)").is_none());
    }

    #[test]
    fn rejects_malformed() {
        assert!(lift_sexpr("(+ a").is_none());
        assert!(lift_sexpr("(+ a b) junk").is_none());
        assert!(lift_sexpr("").is_none());
    }

    #[test]
    fn extra_vars_get_high_slots() {
        let (_, vars) = lift_sexpr("(+ c d)").unwrap();
        // c,d are not a/b so they take slots >= 2 and never collide.
        assert!(vars.values().all(|&s| s >= 2));
        assert_ne!(vars.get("c"), vars.get("d"));
    }
}
