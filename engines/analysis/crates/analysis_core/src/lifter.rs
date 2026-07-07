//! Rule-based VM-handler semantic lifter — Masterplan v8.0 Part 1 §2 /
//! Phase D2 ("AI-Graph Lifter"), host-testable model.
//!
//! Classical devirtualizers hand-parse a VM's bytecode. We instead *emulate a
//! handler* over a symbolic stack and classify its net effect into a semantic
//! op (PUSH/POP/ADD/XOR/…), independent of the concrete protector. The real
//! platform augments this with a Transformer model over x64 chains; this module
//! is the deterministic symbolic core, which is what makes it unit-testable.
//!
//! A handler is given as a sequence of stack-machine primitives (the shape a
//! decoder recovers from the handler body). We run it on a symbolic stack of
//! opaque input slots and read off what it did.

/// Binary ALU operation a handler may implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
}

/// A stack-machine primitive recovered from a handler body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prim {
    /// Read an immediate from the bytecode stream (`vIP`) and push it.
    PushConst(i64),
    /// Push an opaque external value (a register/memory read).
    PushExternal(u32),
    /// Pop and discard the top.
    Pop,
    /// Pop `y`, pop `x`, push `x <op> y`.
    Alu(AluOp),
    /// Recognised junk / no-op (polymorphic filler).
    Nop,
}

/// The lifted semantic meaning of a whole handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemOp {
    /// Pushes a constant (`VM_PUSH_IMM`).
    LoadConst(i64),
    /// Pushes an external value (`VM_PUSH`).
    Push,
    /// Pops one value (`VM_POP`).
    PopOne,
    /// Consumes the top two stack operands and pushes their combination.
    Binary(AluOp),
    /// Could not be classified as a canonical op.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sym {
    Const(i64),
    Slot(u32),
    Ext(u32),
    Bin(AluOp, Box<Sym>, Box<Sym>),
}

/// Number of opaque input slots the symbolic stack starts with.
const INPUT_SLOTS: u32 = 4;

/// Lift a handler body to its semantic op by symbolic emulation.
pub fn lift_handler(body: &[Prim]) -> SemOp {
    // Bottom .. top; top is the last element. Start with opaque input slots.
    let mut stack: Vec<Sym> = (0..INPUT_SLOTS).rev().map(Sym::Slot).collect();
    let start_len = stack.len();

    for p in body {
        match p {
            Prim::Nop => {}
            Prim::PushConst(c) => stack.push(Sym::Const(*c)),
            Prim::PushExternal(id) => stack.push(Sym::Ext(*id)),
            Prim::Pop => {
                if stack.pop().is_none() {
                    return SemOp::Unknown; // stack underflow → not a clean handler
                }
            }
            Prim::Alu(op) => {
                let (Some(y), Some(x)) = (stack.pop(), stack.pop()) else {
                    return SemOp::Unknown;
                };
                stack.push(Sym::Bin(*op, Box::new(x), Box::new(y)));
            }
        }
    }

    let delta = stack.len() as i64 - start_len as i64;
    let top = stack.last();
    match (delta, top) {
        (1, Some(Sym::Const(c))) => SemOp::LoadConst(*c),
        (1, Some(Sym::Ext(_))) => SemOp::Push,
        (-1, _) => {
            // A binary ALU handler nets -1 and leaves `Bin(op, Slot(a), Slot(b))`
            // built from the two original top operands.
            if let Some(Sym::Bin(op, x, y)) = top {
                if matches!(**x, Sym::Slot(_)) && matches!(**y, Sym::Slot(_)) {
                    return SemOp::Binary(*op);
                }
            }
            SemOp::PopOne
        }
        _ => SemOp::Unknown,
    }
}

/// A tiny CFG summary of a decoded interpreter, to confirm the classic
/// fetch-decode-dispatch loop shape before lifting handlers.
#[derive(Debug, Clone)]
pub struct DispatchLoop {
    /// Does the loop read the bytecode pointer (`vIP`) each iteration?
    pub reads_vip: bool,
    /// Number of distinct handlers the dispatch jumps to.
    pub handler_count: usize,
    /// Do handlers return to the dispatcher (loop back)?
    pub handlers_return: bool,
}

impl DispatchLoop {
    /// A fetch-decode-dispatch loop: reads vIP, fans out to many handlers, each
    /// returning to the hub.
    pub fn is_interpreter(&self, min_handlers: usize) -> bool {
        self.reads_vip && self.handlers_return && self.handler_count >= min_handlers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifts_push_imm() {
        assert_eq!(lift_handler(&[Prim::Nop, Prim::PushConst(0x42), Prim::Nop]),
            SemOp::LoadConst(0x42));
    }

    #[test]
    fn lifts_push_external() {
        assert_eq!(lift_handler(&[Prim::PushExternal(7)]), SemOp::Push);
    }

    #[test]
    fn lifts_add_and_xor_handlers() {
        // Classic VM ALU handler: consume the two top operands, push result.
        assert_eq!(lift_handler(&[Prim::Alu(AluOp::Add)]), SemOp::Binary(AluOp::Add));
        assert_eq!(lift_handler(&[Prim::Nop, Prim::Alu(AluOp::Xor)]), SemOp::Binary(AluOp::Xor));
    }

    #[test]
    fn lifts_pop() {
        assert_eq!(lift_handler(&[Prim::Pop]), SemOp::PopOne);
    }

    #[test]
    fn junk_only_handler_is_identity_unknown() {
        // Pure nops change nothing → delta 0 → not a canonical op.
        assert_eq!(lift_handler(&[Prim::Nop, Prim::Nop]), SemOp::Unknown);
    }

    #[test]
    fn interpreter_loop_shape() {
        let d = DispatchLoop { reads_vip: true, handler_count: 64, handlers_return: true };
        assert!(d.is_interpreter(16));
        let not = DispatchLoop { reads_vip: false, handler_count: 64, handlers_return: true };
        assert!(!not.is_interpreter(16));
    }
}
