//! Forced execution of opaque handler bodies via the IL micro-emulator
//! (Singularity Sandbox v11 §9; Masterplan v8 Part 1.3 "decrypt stubs").
//!
//! [`HandlerSynthesizer`](crate::handler_synth::HandlerSynthesizer) recovers a
//! handler's semantics from concrete input→output samples. For a plain ALU
//! handler those samples fall out of a runtime trace, but a **decrypt stub**
//! (self-modifying / key-derived / crypto) rarely exposes clean I/O rows while
//! the target VM runs — the interesting behaviour only happens once, deep
//! inside the protector.
//!
//! This module closes that gap by *driving* the handler ourselves: we take its
//! decoded CIL body and run it in the [`emu_core`] micro-emulator over a grid of
//! probe inputs, harvesting the `(inputs → output)` rows the synthesizer needs.
//! Nothing here decides correctness — the emulator only manufactures
//! observations, which then pass through the exact same verification gate as
//! runtime samples. A hallucinated body cannot slip through: if the recovered
//! S-expression does not reproduce every forced row, synthesis rejects it.

use crate::handler_synth::IoSample;
use emu_core::il_emu::{EmuResult, IlEmu, IlInstr, Value};
use std::collections::BTreeMap;

/// Drives opaque handler bodies through the IL micro-emulator to manufacture
/// the I/O samples the synthesizer verifies against.
#[derive(Debug, Clone)]
pub struct ForcedExecutor {
    /// Per-run instruction budget (guards against non-terminating stubs).
    budget: u32,
    /// The `(a, b)` probe grid fed as the handler's two arguments.
    probes: Vec<(i64, i64)>,
}

impl Default for ForcedExecutor {
    fn default() -> Self {
        ForcedExecutor {
            budget: 100_000,
            // A deliberately diverse grid: mixes signs, powers of two, small
            // shift counts and byte-boundary values so distinct ALU/crypto
            // behaviours produce distinguishable output columns.
            probes: vec![
                (2, 3),
                (10, 7),
                (0, 0),
                (255, 15),
                (123, 45),
                (1, 5),
                (0xFF, 8),
                (7, 7),
                (-4, 4),
                (1000, 1),
                (65535, 3),
                (42, 0),
            ],
        }
    }
}

impl ForcedExecutor {
    /// Construct with an explicit budget and probe grid (mainly for tests).
    pub fn with_probes(budget: u32, probes: Vec<(i64, i64)>) -> Self {
        ForcedExecutor { budget, probes }
    }

    /// Force-execute a two-argument (`a`, `b`) handler `body` over the probe
    /// grid, returning one [`IoSample`] per probe that produced an integer
    /// result. Probes that exhaust the budget, throw, or return a non-integer
    /// are skipped rather than guessed at — synthesis then verifies whatever
    /// rows we did observe.
    pub fn observe_binary(&self, body: &[IlInstr]) -> Vec<IoSample> {
        let mut samples = Vec::with_capacity(self.probes.len());
        for &(a, b) in &self.probes {
            let args = vec![Value::I64(a), Value::I64(b)];
            let mut emu = IlEmu::new(0, args, self.budget);
            if let EmuResult::Returned(Value::I64(out)) = emu.run(body) {
                let mut inputs = BTreeMap::new();
                inputs.insert("a".to_string(), a);
                inputs.insert("b".to_string(), b);
                samples.push(IoSample { inputs, output: out });
            }
        }
        samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emu_core::il_emu::{IlOpcode, Operand};

    /// Helper: build an instruction with no operand.
    fn ins(offset: u32, opcode: IlOpcode) -> IlInstr {
        IlInstr { offset, opcode, operand: Operand::None }
    }

    /// `ldarg.0; ldarg.1; add; ret` — the canonical two-operand add handler.
    fn add_body() -> Vec<IlInstr> {
        vec![
            IlInstr { offset: 0, opcode: IlOpcode::Ldarg, operand: Operand::Index(0) },
            IlInstr { offset: 1, opcode: IlOpcode::Ldarg, operand: Operand::Index(1) },
            ins(2, IlOpcode::Add),
            ins(3, IlOpcode::Ret),
        ]
    }

    /// `ldarg.0; ldarg.1; xor; ret`.
    fn xor_body() -> Vec<IlInstr> {
        vec![
            IlInstr { offset: 0, opcode: IlOpcode::Ldarg, operand: Operand::Index(0) },
            IlInstr { offset: 1, opcode: IlOpcode::Ldarg, operand: Operand::Index(1) },
            ins(2, IlOpcode::Xor),
            ins(3, IlOpcode::Ret),
        ]
    }

    #[test]
    fn forced_add_matches_arithmetic() {
        let fx = ForcedExecutor::default();
        let samples = fx.observe_binary(&add_body());
        assert_eq!(samples.len(), fx.probes.len());
        for s in &samples {
            let a = s.inputs["a"];
            let b = s.inputs["b"];
            assert_eq!(s.output, a.wrapping_add(b));
        }
    }

    #[test]
    fn forced_samples_drive_synthesis() {
        use crate::handler_synth::HandlerSynthesizer;
        use crate::hypothesizer::NullHypothesizer;

        // No runtime samples exist for this stub; forced execution manufactures
        // them, and enumeration then recovers the verified semantics.
        let fx = ForcedExecutor::default();
        let synth = HandlerSynthesizer::new(NullHypothesizer);

        let add = fx.observe_binary(&add_body());
        assert_eq!(synth.synthesize(&add, "").expect("add").sexpr, "(+ a b)");

        let xor = fx.observe_binary(&xor_body());
        assert_eq!(synth.synthesize(&xor, "").expect("xor").sexpr, "(^ a b)");
    }

    #[test]
    fn non_returning_body_yields_no_samples() {
        // A body that never returns a value (empty) produces no observations
        // rather than a fabricated one.
        let fx = ForcedExecutor::with_probes(1000, vec![(1, 2), (3, 4)]);
        assert!(fx.observe_binary(&[]).is_empty());
    }
}
