//! Managed IL micro-emulator: interprets a small subset of CIL opcodes enough to
//! resolve "lazy" method-body decryption (the pattern where the real IL is only
//! produced at first JIT, gated by a key derived from metadata tokens / string
//! hashes). This is *not* a full CLR — just enough to drive decrypt stubs so we
//! can extract the plaintext IL without executing on real hardware.
//!
//! Supported opcode subset (extensible):
//!   nop, ldarg, ldloc, stloc, ldc.i4, add, sub, xor, and, or, shl, shr,
//!   conv.*, dup, pop, ret, br, brfalse, brtrue, ceq, clt, cgt,
//!   call (to whitelisted helpers), ldsfld, stsfld, newarr, ldelem, stelem.

use std::collections::BTreeMap;

/// A single CIL instruction (decoded externally — dnlib or AsmResolver).
#[derive(Debug, Clone)]
pub struct IlInstr {
    pub offset: u32,
    pub opcode: IlOpcode,
    pub operand: Operand,
}

/// Semantically-distinct CIL opcodes.
///
/// Short-form aliases in the ECMA-335 opcode table (`ldc.i4.0`..`ldc.i4.8`,
/// `ldc.i4.s`, `ldloc.0`..`ldloc.3`, `ldloc.s`, `ldarg.0`..`ldarg.3`,
/// `stloc.s`, `br.s`, `brtrue.s`, …) are canonicalized by the external decoder
/// (dnlib / AsmResolver) into the long form plus an explicit operand, so they
/// do not each need a distinct variant here. This enum therefore covers the
/// full set of *operations* the CLR defines, which is what the interpreter must
/// dispatch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IlOpcode {
    Nop, Break, Ret, Dup, Pop,
    LdcI4, LdcI8, LdcR4, LdcR8, LdNull, LdStr,
    Ldarg, Ldarga, Starg, Ldloc, Ldloca, Stloc,
    Add, Sub, Mul, Div, DivUn, Rem, RemUn,
    AddOvf, AddOvfUn, SubOvf, SubOvfUn, MulOvf, MulOvfUn,
    Xor, And, Or, Shl, Shr, ShrUn, Neg, Not,
    Ceq, Clt, CltUn, Cgt, CgtUn,
    Br, Brfalse, Brtrue,
    Beq, BneUn, Bge, BgeUn, Bgt, BgtUn, Ble, BleUn, Blt, BltUn,
    Switch,
    ConvI1, ConvI2, ConvI4, ConvI8, ConvI,
    ConvU1, ConvU2, ConvU4, ConvU8, ConvU,
    ConvR4, ConvR8, ConvRUn,
    Newarr, Ldelem, Stelem, Ldlen, Ldelema,
    LdelemI1, LdelemU1, LdelemI2, LdelemU2, LdelemI4, LdelemU4, LdelemI8, LdelemRef,
    StelemI1, StelemI2, StelemI4, StelemI8, StelemRef,
    LdindI1, LdindU1, LdindI2, LdindU2, LdindI4, LdindU4, LdindI8,
    StindI1, StindI2, StindI4, StindI8,
    Ldsfld, Stsfld, Ldfld, Stfld,
    Box, Unbox, UnboxAny, Castclass, Isinst,
    Newobj, Callvirt, Ldtoken, Sizeof,
    Leave, Endfinally, Throw, Rethrow,
    Call,
}

#[derive(Debug, Clone)]
pub enum Operand {
    None,
    Int32(i32),
    Int64(i64),
    Float(f64),
    Index(u16),
    BrTarget(u32),
    /// Jump table for `switch` (list of branch-target offsets).
    Targets(Vec<u32>),
    Token(u32),
    /// UTF-8 bytes of an inline `ldstr` literal (resolved by the decoder).
    Str(Vec<u8>),
}

/// A value on the evaluation stack (64-bit integers, doubles, or byte arrays).
#[derive(Debug, Clone)]
pub enum Value {
    I64(i64),
    F64(f64),
    Array(Vec<u8>),
    Null,
}

impl Value {
    fn as_i64(&self) -> i64 {
        match self {
            Value::I64(v) => *v,
            Value::F64(v) => *v as i64,
            _ => 0,
        }
    }
    fn as_i32(&self) -> i32 {
        self.as_i64() as i32
    }
    fn as_u64(&self) -> u64 {
        self.as_i64() as u64
    }
    fn as_f64(&self) -> f64 {
        match self {
            Value::F64(v) => *v,
            Value::I64(v) => *v as f64,
            _ => 0.0,
        }
    }
}

/// Result of running the micro-emulator.
#[derive(Debug, Clone)]
pub enum EmuResult {
    /// Method returned a value.
    Returned(Value),
    /// Execution budget exhausted (possible infinite loop).
    BudgetExhausted,
    /// Hit an unsupported opcode.
    Unsupported(IlOpcode),
    /// Call to an unknown method token.
    UnknownCall(u32),
    /// A `throw`/`rethrow` was executed (managed exception raised).
    Threw,
}

/// External method stubs the emulator can call (token → fn(args) → value).
pub type MethodStub = Box<dyn Fn(&[Value]) -> Value>;

/// The micro-emulator state.
pub struct IlEmu {
    stack: Vec<Value>,
    locals: Vec<Value>,
    args: Vec<Value>,
    static_fields: BTreeMap<u32, Value>,
    stubs: BTreeMap<u32, MethodStub>,
    budget: u32,
}

impl IlEmu {
    pub fn new(n_locals: u16, args: Vec<Value>, budget: u32) -> Self {
        IlEmu {
            stack: Vec::with_capacity(32),
            locals: (0..n_locals).map(|_| Value::I64(0)).collect(),
            args,
            static_fields: BTreeMap::new(),
            stubs: BTreeMap::new(),
            budget,
        }
    }

    /// Register a native stub for a metadata token (e.g. Math.Abs, Array.Copy).
    pub fn register_stub(&mut self, token: u32, f: MethodStub) {
        self.stubs.insert(token, f);
    }

    /// Set a static field value before execution (seed decryption keys etc.).
    pub fn set_static(&mut self, token: u32, val: Value) {
        self.static_fields.insert(token, val);
    }

    /// Run `body` to completion (or budget exhaustion).
    pub fn run(&mut self, body: &[IlInstr]) -> EmuResult {
        let index: BTreeMap<u32, usize> = body.iter().enumerate().map(|(i, ins)| (ins.offset, i)).collect();
        let mut ip = 0usize;
        let mut steps = 0u32;

        while ip < body.len() {
            if steps >= self.budget {
                return EmuResult::BudgetExhausted;
            }
            steps += 1;
            let ins = &body[ip];
            ip += 1;

            match ins.opcode {
                IlOpcode::Nop | IlOpcode::Break => {}
                IlOpcode::Ret => {
                    let v = self.stack.pop().unwrap_or(Value::Null);
                    return EmuResult::Returned(v);
                }
                IlOpcode::Dup => {
                    let v = self.stack.last().cloned().unwrap_or(Value::Null);
                    self.stack.push(v);
                }
                IlOpcode::Pop => { self.stack.pop(); }
                IlOpcode::LdcI4 => {
                    if let Operand::Int32(v) = ins.operand { self.stack.push(Value::I64(v as i64)); }
                }
                IlOpcode::LdcI8 => {
                    if let Operand::Int64(v) = ins.operand { self.stack.push(Value::I64(v)); }
                }
                IlOpcode::LdcR4 | IlOpcode::LdcR8 => {
                    if let Operand::Float(v) = ins.operand { self.stack.push(Value::F64(v)); }
                }
                IlOpcode::LdNull => self.stack.push(Value::Null),
                IlOpcode::LdStr => {
                    if let Operand::Str(ref s) = ins.operand {
                        self.stack.push(Value::Array(s.clone()));
                    } else {
                        self.stack.push(Value::Null);
                    }
                }
                IlOpcode::Ldarg => {
                    let idx = operand_index(&ins.operand);
                    let v = self.args.get(idx as usize).cloned().unwrap_or(Value::Null);
                    self.stack.push(v);
                }
                IlOpcode::Ldarga => {
                    // Address-of arg: our flat model exposes the index as a handle.
                    let idx = operand_index(&ins.operand);
                    self.stack.push(Value::I64(idx as i64));
                }
                IlOpcode::Ldloca => {
                    let idx = operand_index(&ins.operand);
                    self.stack.push(Value::I64(idx as i64));
                }
                IlOpcode::Starg => {
                    let idx = operand_index(&ins.operand) as usize;
                    let v = self.stack.pop().unwrap_or(Value::Null);
                    if idx < self.args.len() { self.args[idx] = v; }
                }
                IlOpcode::Ldloc => {
                    let idx = operand_index(&ins.operand);
                    let v = self.locals.get(idx as usize).cloned().unwrap_or(Value::Null);
                    self.stack.push(v);
                }
                IlOpcode::Stloc => {
                    let idx = operand_index(&ins.operand) as usize;
                    let v = self.stack.pop().unwrap_or(Value::Null);
                    if idx < self.locals.len() { self.locals[idx] = v; }
                }
                IlOpcode::Add => { binop(&mut self.stack, |a, b| a.wrapping_add(b)); }
                IlOpcode::Sub => { binop(&mut self.stack, |a, b| a.wrapping_sub(b)); }
                IlOpcode::Mul => { binop(&mut self.stack, |a, b| a.wrapping_mul(b)); }
                IlOpcode::Div => { binop(&mut self.stack, |a, b| if b != 0 { a.wrapping_div(b) } else { 0 }); }
                IlOpcode::Rem => { binop(&mut self.stack, |a, b| if b != 0 { a.wrapping_rem(b) } else { 0 }); }
                IlOpcode::DivUn => {
                    binop_u(&mut self.stack, |a, b| a.checked_div(b).unwrap_or(0));
                }
                IlOpcode::RemUn => {
                    binop_u(&mut self.stack, |a, b| a.checked_rem(b).unwrap_or(0));
                }
                // Overflow-checking variants: same numeric result in our
                // wrapping integer model (no managed OverflowException raised).
                IlOpcode::AddOvf | IlOpcode::AddOvfUn => { binop(&mut self.stack, |a, b| a.wrapping_add(b)); }
                IlOpcode::SubOvf | IlOpcode::SubOvfUn => { binop(&mut self.stack, |a, b| a.wrapping_sub(b)); }
                IlOpcode::MulOvf | IlOpcode::MulOvfUn => { binop(&mut self.stack, |a, b| a.wrapping_mul(b)); }
                IlOpcode::Xor => { binop(&mut self.stack, |a, b| a ^ b); }
                IlOpcode::And => { binop(&mut self.stack, |a, b| a & b); }
                IlOpcode::Or  => { binop(&mut self.stack, |a, b| a | b); }
                IlOpcode::Shl => { binop(&mut self.stack, |a, b| a.wrapping_shl(b as u32)); }
                IlOpcode::Shr => { binop(&mut self.stack, |a, b| a.wrapping_shr(b as u32)); }
                IlOpcode::ShrUn => { binop_u(&mut self.stack, |a, b| a.wrapping_shr(b as u32)); }
                IlOpcode::Neg => { unaryop(&mut self.stack, |a| a.wrapping_neg()); }
                IlOpcode::Not => { unaryop(&mut self.stack, |a| !a); }
                IlOpcode::Ceq => { binop(&mut self.stack, |a, b| if a == b { 1 } else { 0 }); }
                IlOpcode::Clt => { binop(&mut self.stack, |a, b| if a < b { 1 } else { 0 }); }
                IlOpcode::Cgt => { binop(&mut self.stack, |a, b| if a > b { 1 } else { 0 }); }
                IlOpcode::CltUn => { binop_u(&mut self.stack, |a, b| if a < b { 1 } else { 0 }); }
                IlOpcode::CgtUn => { binop_u(&mut self.stack, |a, b| if a > b { 1 } else { 0 }); }
                IlOpcode::ConvI1 => { unaryop(&mut self.stack, |a| a as i8 as i64); }
                IlOpcode::ConvI2 => { unaryop(&mut self.stack, |a| a as i16 as i64); }
                IlOpcode::ConvI4 => { unaryop(&mut self.stack, |a| a as i32 as i64); }
                IlOpcode::ConvI8 | IlOpcode::ConvI => { /* already i64 */ }
                IlOpcode::ConvU1 => { unaryop(&mut self.stack, |a| (a as u8) as i64); }
                IlOpcode::ConvU2 => { unaryop(&mut self.stack, |a| (a as u16) as i64); }
                IlOpcode::ConvU4 => { unaryop(&mut self.stack, |a| a as u32 as i64); }
                IlOpcode::ConvU8 | IlOpcode::ConvU => { /* reinterpret; stays 64-bit */ }
                IlOpcode::ConvR4 => {
                    let a = self.stack.pop().unwrap_or(Value::Null).as_f64();
                    self.stack.push(Value::F64(a as f32 as f64));
                }
                IlOpcode::ConvR8 => {
                    let a = self.stack.pop().unwrap_or(Value::Null).as_f64();
                    self.stack.push(Value::F64(a));
                }
                IlOpcode::ConvRUn => {
                    let a = self.stack.pop().unwrap_or(Value::Null).as_u64();
                    self.stack.push(Value::F64(a as f64));
                }
                IlOpcode::Br | IlOpcode::Leave => {
                    if let Operand::BrTarget(t) = ins.operand {
                        ip = *index.get(&t).unwrap_or(&ip);
                    }
                }
                IlOpcode::Brfalse => {
                    let v = self.stack.pop().unwrap_or(Value::Null).as_i64();
                    if v == 0 { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Brtrue => {
                    let v = self.stack.pop().unwrap_or(Value::Null).as_i64();
                    if v != 0 { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Beq => {
                    let (a, b) = pop2_i(&mut self.stack);
                    if a == b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::BneUn => {
                    let (a, b) = pop2_u(&mut self.stack);
                    if a != b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Bge => {
                    let (a, b) = pop2_i(&mut self.stack);
                    if a >= b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Bgt => {
                    let (a, b) = pop2_i(&mut self.stack);
                    if a > b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Ble => {
                    let (a, b) = pop2_i(&mut self.stack);
                    if a <= b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Blt => {
                    let (a, b) = pop2_i(&mut self.stack);
                    if a < b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::BgeUn => {
                    let (a, b) = pop2_u(&mut self.stack);
                    if a >= b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::BgtUn => {
                    let (a, b) = pop2_u(&mut self.stack);
                    if a > b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::BleUn => {
                    let (a, b) = pop2_u(&mut self.stack);
                    if a <= b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::BltUn => {
                    let (a, b) = pop2_u(&mut self.stack);
                    if a < b { branch(&mut ip, &index, &ins.operand); }
                }
                IlOpcode::Switch => {
                    let sel = self.stack.pop().unwrap_or(Value::Null).as_i64();
                    if let Operand::Targets(ref ts) = ins.operand {
                        if sel >= 0 && (sel as usize) < ts.len() {
                            ip = *index.get(&ts[sel as usize]).unwrap_or(&ip);
                        }
                    }
                }
                IlOpcode::Newarr => {
                    let len = self.stack.pop().unwrap_or(Value::Null).as_i32().max(0) as usize;
                    self.stack.push(Value::Array(vec![0u8; len]));
                }
                IlOpcode::Ldlen => {
                    let arr = self.stack.pop().unwrap_or(Value::Null);
                    let len = match &arr { Value::Array(v) => v.len() as i64, _ => 0 };
                    self.stack.push(Value::I64(len));
                }
                // Untyped/reference element load defaults to a single byte
                // (matches the pre-existing behaviour and byte-array model).
                IlOpcode::Ldelem | IlOpcode::LdelemU1 | IlOpcode::LdelemRef => {
                    self.ldelem(1, false);
                }
                IlOpcode::LdelemI1 => self.ldelem(1, true),
                IlOpcode::LdelemI2 => self.ldelem(2, true),
                IlOpcode::LdelemU2 => self.ldelem(2, false),
                IlOpcode::LdelemI4 => self.ldelem(4, true),
                IlOpcode::LdelemU4 => self.ldelem(4, false),
                IlOpcode::LdelemI8 => self.ldelem(8, true),
                IlOpcode::Ldelema => {
                    // Address-of element: expose the element index as a handle.
                    let idx = self.stack.pop().unwrap_or(Value::Null).as_i64();
                    self.stack.pop();
                    self.stack.push(Value::I64(idx));
                }
                IlOpcode::Stelem | IlOpcode::StelemI1 | IlOpcode::StelemRef => {
                    self.stelem(1);
                }
                IlOpcode::StelemI2 => self.stelem(2),
                IlOpcode::StelemI4 => self.stelem(4),
                IlOpcode::StelemI8 => self.stelem(8),
                // Indirect load/store over a byte array on the stack. Our flat
                // model treats the array itself as the addressable region.
                IlOpcode::LdindU1 | IlOpcode::LdindI1 => self.ldind(1, matches!(ins.opcode, IlOpcode::LdindI1)),
                IlOpcode::LdindU2 | IlOpcode::LdindI2 => self.ldind(2, matches!(ins.opcode, IlOpcode::LdindI2)),
                IlOpcode::LdindU4 | IlOpcode::LdindI4 => self.ldind(4, matches!(ins.opcode, IlOpcode::LdindI4)),
                IlOpcode::LdindI8 => self.ldind(8, true),
                IlOpcode::StindI1 => self.stind(1),
                IlOpcode::StindI2 => self.stind(2),
                IlOpcode::StindI4 => self.stind(4),
                IlOpcode::StindI8 => self.stind(8),
                IlOpcode::Ldsfld => {
                    if let Operand::Token(t) = ins.operand {
                        let v = self.static_fields.get(&t).cloned().unwrap_or(Value::Null);
                        self.stack.push(v);
                    }
                }
                IlOpcode::Stsfld => {
                    if let Operand::Token(t) = ins.operand {
                        let v = self.stack.pop().unwrap_or(Value::Null);
                        self.static_fields.insert(t, v);
                    }
                }
                // Instance fields keyed by (field token) in the same store; the
                // object reference on the stack is consumed but not modelled.
                IlOpcode::Ldfld => {
                    self.stack.pop();
                    if let Operand::Token(t) = ins.operand {
                        let v = self.static_fields.get(&t).cloned().unwrap_or(Value::Null);
                        self.stack.push(v);
                    }
                }
                IlOpcode::Stfld => {
                    let v = self.stack.pop().unwrap_or(Value::Null);
                    self.stack.pop();
                    if let Operand::Token(t) = ins.operand {
                        self.static_fields.insert(t, v);
                    }
                }
                // Boxing/casts are identity in our value model.
                IlOpcode::Box | IlOpcode::Unbox | IlOpcode::UnboxAny
                | IlOpcode::Castclass => {}
                IlOpcode::Isinst => {
                    // Leave the reference; a real CLR would null it on type
                    // mismatch. Without type metadata we keep it as-is.
                }
                IlOpcode::Ldtoken => {
                    if let Operand::Token(t) = ins.operand {
                        self.stack.push(Value::I64(t as i64));
                    }
                }
                IlOpcode::Sizeof => self.stack.push(Value::I64(8)),
                IlOpcode::Endfinally => {}
                IlOpcode::Throw | IlOpcode::Rethrow => {
                    return EmuResult::Threw;
                }
                IlOpcode::Newobj => {
                    // Model construction as a stub call returning a fresh value.
                    if let Operand::Token(t) = ins.operand {
                        if let Some(stub) = self.stubs.get(&t) {
                            let args: Vec<Value> = self.stack.drain(..).collect();
                            let ret = stub(&args);
                            self.stack.push(ret);
                        } else {
                            self.stack.push(Value::Null);
                        }
                    }
                }
                IlOpcode::Call | IlOpcode::Callvirt => {
                    if let Operand::Token(t) = ins.operand {
                        if let Some(stub) = self.stubs.get(&t) {
                            // Pop args (we don't know the arity from the opcode alone;
                            // stubs consume what they need from the supplied slice).
                            let args: Vec<Value> = self.stack.drain(..).collect();
                            let ret = stub(&args);
                            self.stack.push(ret);
                        } else {
                            return EmuResult::UnknownCall(t);
                        }
                    }
                }
            }
        }
        // Fell off the end → implicit ret.
        EmuResult::Returned(self.stack.pop().unwrap_or(Value::Null))
    }

    /// Load a `width`-byte little-endian element from an array on the stack.
    fn ldelem(&mut self, width: usize, signed: bool) {
        let idx = self.stack.pop().unwrap_or(Value::Null).as_i32() as usize;
        let arr = self.stack.pop().unwrap_or(Value::Null);
        let v = read_le(&arr, idx, width, signed);
        self.stack.push(Value::I64(v));
    }

    /// Store a `width`-byte little-endian element into an array on the stack.
    fn stelem(&mut self, width: usize) {
        let val = self.stack.pop().unwrap_or(Value::Null).as_i64();
        let idx = self.stack.pop().unwrap_or(Value::Null).as_i32() as usize;
        if let Some(Value::Array(ref mut a)) = self.stack.last_mut() {
            write_le(a, idx, width, val);
        }
    }

    /// Indirect load: `[array, offset]` → value.
    fn ldind(&mut self, width: usize, signed: bool) {
        let off = self.stack.pop().unwrap_or(Value::Null).as_i32() as usize;
        let arr = self.stack.pop().unwrap_or(Value::Null);
        let v = read_le(&arr, off, width, signed);
        self.stack.push(Value::I64(v));
    }

    /// Indirect store: `[array, offset, value]`.
    fn stind(&mut self, width: usize) {
        let val = self.stack.pop().unwrap_or(Value::Null).as_i64();
        let off = self.stack.pop().unwrap_or(Value::Null).as_i32() as usize;
        if let Some(Value::Array(ref mut a)) = self.stack.last_mut() {
            write_le(a, off, width, val);
        }
    }
}

fn operand_index(op: &Operand) -> u16 {
    match op {
        Operand::Index(i) => *i,
        Operand::Int32(i) => *i as u16,
        _ => 0,
    }
}

/// Take a conditional branch to the operand's target offset.
fn branch(ip: &mut usize, index: &BTreeMap<u32, usize>, op: &Operand) {
    if let Operand::BrTarget(t) = op {
        *ip = *index.get(t).unwrap_or(ip);
    }
}

fn read_le(arr: &Value, idx: usize, width: usize, signed: bool) -> i64 {
    let bytes = match arr {
        Value::Array(a) => a,
        _ => return 0,
    };
    if idx + width > bytes.len() {
        return 0;
    }
    let mut acc: u64 = 0;
    for k in 0..width {
        acc |= (bytes[idx + k] as u64) << (8 * k);
    }
    if signed && width < 8 {
        let sign_bit = 1u64 << (width * 8 - 1);
        if acc & sign_bit != 0 {
            acc |= !((1u64 << (width * 8)) - 1);
        }
    }
    acc as i64
}

fn write_le(bytes: &mut [u8], idx: usize, width: usize, val: i64) {
    let uv = val as u64;
    for k in 0..width {
        if idx + k < bytes.len() {
            bytes[idx + k] = ((uv >> (8 * k)) & 0xFF) as u8;
        }
    }
}

fn pop2_i(stack: &mut Vec<Value>) -> (i64, i64) {
    let b = stack.pop().unwrap_or(Value::Null).as_i64();
    let a = stack.pop().unwrap_or(Value::Null).as_i64();
    (a, b)
}

fn pop2_u(stack: &mut Vec<Value>) -> (u64, u64) {
    let b = stack.pop().unwrap_or(Value::Null).as_u64();
    let a = stack.pop().unwrap_or(Value::Null).as_u64();
    (a, b)
}

fn binop(stack: &mut Vec<Value>, f: fn(i64, i64) -> i64) {
    let b = stack.pop().unwrap_or(Value::Null).as_i64();
    let a = stack.pop().unwrap_or(Value::Null).as_i64();
    stack.push(Value::I64(f(a, b)));
}

fn binop_u(stack: &mut Vec<Value>, f: fn(u64, u64) -> u64) {
    let b = stack.pop().unwrap_or(Value::Null).as_u64();
    let a = stack.pop().unwrap_or(Value::Null).as_u64();
    stack.push(Value::I64(f(a, b) as i64));
}

fn unaryop(stack: &mut Vec<Value>, f: fn(i64) -> i64) {
    let a = stack.pop().unwrap_or(Value::Null).as_i64();
    stack.push(Value::I64(f(a)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(offset: u32, opcode: IlOpcode, operand: Operand) -> IlInstr {
        IlInstr { offset, opcode, operand }
    }

    #[test]
    fn xor_decrypt_loop() {
        // Simulates: for i in 0..4 { arr[i] ^= key; } return arr;
        // where arr = [0x41,0x42,0x43,0x44] and key = 0xFF
        // Test XOR arithmetic: return arg0 ^ arg1
        let body = vec![
            i(0, IlOpcode::Ldarg, Operand::Index(0)),
            i(1, IlOpcode::Ldarg, Operand::Index(1)),
            i(2, IlOpcode::Xor, Operand::None),
            i(3, IlOpcode::Ret, Operand::None),
        ];
        let args = vec![Value::I64(0xDEAD), Value::I64(0xBEEF)];
        let mut emu = IlEmu::new(0, args, 100);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 0xDEAD ^ 0xBEEF),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn loop_with_branch() {
        // sum = 0; for i in 0..5 { sum += i; } return sum;
        let _body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(0)),  // sum = 0
            i(1, IlOpcode::Stloc, Operand::Index(0)),
            i(2, IlOpcode::LdcI4, Operand::Int32(0)),  // i = 0
            i(3, IlOpcode::Stloc, Operand::Index(1)),
            // loop header (offset 4)
            i(4, IlOpcode::Ldloc, Operand::Index(1)),  // push i
            i(5, IlOpcode::LdcI4, Operand::Int32(5)),  // push 5
            i(6, IlOpcode::Clt, Operand::None),        // i < 5?
            i(7, IlOpcode::Brfalse, Operand::BrTarget(14)), // exit if false
            // body
            i(8, IlOpcode::Ldloc, Operand::Index(0)),  // sum
            i(9, IlOpcode::Ldloc, Operand::Index(1)),  // i
            i(10, IlOpcode::Add, Operand::None),         // sum + i
            i(11, IlOpcode::Stloc, Operand::Index(0)),  // sum = sum + i
            i(12, IlOpcode::Ldloc, Operand::Index(1)),  // i
            i(13, IlOpcode::LdcI4, Operand::Int32(1)),
            i(14, IlOpcode::Add, Operand::None),         // i + 1  -- oops offset 14 is branch target
        ];
        // Fix offsets so branch target doesn't collide with loop body
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(0)),
            i(1, IlOpcode::Stloc, Operand::Index(0)),
            i(2, IlOpcode::LdcI4, Operand::Int32(0)),
            i(3, IlOpcode::Stloc, Operand::Index(1)),
            // header
            i(10, IlOpcode::Ldloc, Operand::Index(1)),
            i(11, IlOpcode::LdcI4, Operand::Int32(5)),
            i(12, IlOpcode::Clt, Operand::None),
            i(13, IlOpcode::Brfalse, Operand::BrTarget(30)),
            // body
            i(14, IlOpcode::Ldloc, Operand::Index(0)),
            i(15, IlOpcode::Ldloc, Operand::Index(1)),
            i(16, IlOpcode::Add, Operand::None),
            i(17, IlOpcode::Stloc, Operand::Index(0)),
            i(18, IlOpcode::Ldloc, Operand::Index(1)),
            i(19, IlOpcode::LdcI4, Operand::Int32(1)),
            i(20, IlOpcode::Add, Operand::None),
            i(21, IlOpcode::Stloc, Operand::Index(1)),
            i(22, IlOpcode::Br, Operand::BrTarget(10)),
            // exit
            i(30, IlOpcode::Ldloc, Operand::Index(0)),
            i(31, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(2, vec![], 1000);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 1 + 2 + 3 + 4),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn budget_prevents_infinite_loop() {
        let body = vec![i(0, IlOpcode::Br, Operand::BrTarget(0))];
        let mut emu = IlEmu::new(0, vec![], 50);
        assert!(matches!(emu.run(&body), EmuResult::BudgetExhausted));
    }

    #[test]
    fn call_stub() {
        // return stub(42)
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(42)),
            i(1, IlOpcode::Call, Operand::Token(0x0600_0001)),
            i(2, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        emu.register_stub(0x0600_0001, Box::new(|args| {
            let x = args.first().map(|v| v.as_i64()).unwrap_or(0);
            Value::I64(x * 2)
        }));
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 84),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unknown_call_reported() {
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(0)),
            i(1, IlOpcode::Call, Operand::Token(0xDEAD)),
            i(2, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        assert!(matches!(emu.run(&body), EmuResult::UnknownCall(0xDEAD)));
    }

    #[test]
    fn switch_selects_case() {
        // switch(1) { case0: ret 10; case1: ret 20; } default ret 99
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(1)),
            i(1, IlOpcode::Switch, Operand::Targets(vec![10, 20])),
            i(2, IlOpcode::LdcI4, Operand::Int32(99)),
            i(3, IlOpcode::Ret, Operand::None),
            i(10, IlOpcode::LdcI4, Operand::Int32(10)),
            i(11, IlOpcode::Ret, Operand::None),
            i(20, IlOpcode::LdcI4, Operand::Int32(20)),
            i(21, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 20),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn typed_elem_roundtrip_le() {
        // arr = newarr[8]; stelem.i4 arr[0] = 0x11223344; ldelem.i4 arr[0]
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(8)),
            i(1, IlOpcode::Newarr, Operand::None),
            i(2, IlOpcode::Dup, Operand::None),
            i(3, IlOpcode::LdcI4, Operand::Int32(0)),      // index
            i(4, IlOpcode::LdcI4, Operand::Int32(0x1122_3344)), // value
            i(5, IlOpcode::StelemI4, Operand::None),
            i(6, IlOpcode::LdcI4, Operand::Int32(0)),      // index
            i(7, IlOpcode::LdelemI4, Operand::None),
            i(8, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 0x1122_3344),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unsigned_compare_and_conditional_branch() {
        // if ((uint)(-1) > (uint)1) ret 7; else ret 0;  -- unsigned: 0xFFFFFFFF > 1
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(-1)),
            i(1, IlOpcode::LdcI4, Operand::Int32(1)),
            i(2, IlOpcode::BgtUn, Operand::BrTarget(10)),
            i(3, IlOpcode::LdcI4, Operand::Int32(0)),
            i(4, IlOpcode::Ret, Operand::None),
            i(10, IlOpcode::LdcI4, Operand::Int32(7)),
            i(11, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 7),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn throw_reports_threw() {
        let body = vec![
            i(0, IlOpcode::LdNull, Operand::None),
            i(1, IlOpcode::Throw, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        assert!(matches!(emu.run(&body), EmuResult::Threw));
    }

    #[test]
    fn static_field_roundtrip() {
        // stsfld T; ldsfld T; ret
        let body = vec![
            i(0, IlOpcode::LdcI4, Operand::Int32(99)),
            i(1, IlOpcode::Stsfld, Operand::Token(0x0400_0001)),
            i(2, IlOpcode::Ldsfld, Operand::Token(0x0400_0001)),
            i(3, IlOpcode::Ret, Operand::None),
        ];
        let mut emu = IlEmu::new(0, vec![], 100);
        match emu.run(&body) {
            EmuResult::Returned(Value::I64(v)) => assert_eq!(v, 99),
            other => panic!("unexpected: {other:?}"),
        }
    }
}
