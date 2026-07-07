//! MeruVMM hypercall protocol (plan §8.3 VMCALL surface). The guest (or, more
//! precisely, the ring-0 anchor acting on behalf of ring-3 requests) issues
//! `VMCALL` with RAX = command, RCX/RDX = arguments. The VMM returns a status
//! in RAX and an optional payload in RDX.

/// Magic cookie echoed by `VmCall::Ping` so the caller knows MeruVMM is live.
pub const VMCALL_MAGIC: u64 = 0x4D45_5255_564D_4D00; // "MERUVMM\0"

pub const VMCALL_OK: u64 = 0;
pub const VMCALL_ERR_UNKNOWN: u64 = 1;
pub const VMCALL_ERR_ARG: u64 = 2;
pub const VMCALL_ERR_UNSUPPORTED: u64 = 3;

/// Hypercall commands, encoded as the low 16 bits of RAX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmCall {
    /// Echo `VMCALL_MAGIC` — liveness check.
    Ping,
    /// Dump one guest-physical page into a shared output frame.
    DumpPage,
    /// Install an EPT stealth hook (split-view, D24).
    SetEptHook,
    /// Switch the active EPTP view (altp2m).
    SwitchEptp,
    /// Start Intel-PT tracing into the supplied ToPA.
    IptStart,
    /// Stop Intel-PT tracing; returns bytes captured.
    IptStop,
    /// Read the guest GPR block.
    GetRegs,
    /// Enumerate loaded modules via VMI.
    ListModules,
    /// Save a guest snapshot to a numbered slot.
    SnapshotSave,
    /// Restore a guest snapshot from a numbered slot.
    SnapshotRestore,
    /// Arm a snapshot-fuzzing session (D25): rcx = snapshot slot, rdx = config
    /// packed as `input_gva:48 | flags:16`. Zeroes the coverage bitmap.
    FuzzInit,
    /// Set the fuzz breakpoint / return sentinel: rcx = target-return RIP,
    /// rdx = input length cap. Guest is expected to be at the saved snapshot.
    FuzzSetInput,
    /// Run one fuzz iteration: restore the snapshot slot, inject the input the
    /// anchor placed in the shared buffer, resume until a boundary (return RIP,
    /// fault, or exit budget). Returns the [`FuzzOutcome`] code in the payload.
    FuzzRun,
    /// Read the number of newly-covered edges since the last `FuzzRun` (payload)
    /// so the ring-3 scheduler can decide whether the input is "interesting".
    FuzzCoverage,
    /// Reset the fuzz session and drop the coverage bitmap.
    FuzzReset,
    /// Begin time-travel recording (D25/TTD): capture per-basic-block register
    /// and memory deltas into the replay ring. rcx = max frames.
    TtdRecordStart,
    /// Stop TTD recording; payload = number of frames captured.
    TtdRecordStop,
    /// Replay one recorded TTD frame: rcx = frame index. Loads the frame's
    /// register state so the anchor can inspect it. Payload = frame RIP.
    TtdReplay,
    /// Request graceful VMM unload (returns to the anchor).
    Unload,
    /// Unknown / unsupported command.
    Unknown,
}

impl VmCall {
    pub fn from_u64(v: u64) -> Self {
        match v & 0xFFFF {
            0x0000 => VmCall::Ping,
            0x0001 => VmCall::DumpPage,
            0x0002 => VmCall::SetEptHook,
            0x0003 => VmCall::SwitchEptp,
            0x0004 => VmCall::IptStart,
            0x0005 => VmCall::IptStop,
            0x0006 => VmCall::GetRegs,
            0x0007 => VmCall::ListModules,
            0x0008 => VmCall::SnapshotSave,
            0x0009 => VmCall::SnapshotRestore,
            0x000A => VmCall::FuzzInit,
            0x000B => VmCall::FuzzSetInput,
            0x000C => VmCall::FuzzRun,
            0x000D => VmCall::FuzzCoverage,
            0x000E => VmCall::FuzzReset,
            0x000F => VmCall::TtdRecordStart,
            0x0010 => VmCall::TtdRecordStop,
            0x0011 => VmCall::TtdReplay,
            0x00FF => VmCall::Unload,
            _ => VmCall::Unknown,
        }
    }

    pub fn to_u64(self) -> u64 {
        match self {
            VmCall::Ping => 0x0000,
            VmCall::DumpPage => 0x0001,
            VmCall::SetEptHook => 0x0002,
            VmCall::SwitchEptp => 0x0003,
            VmCall::IptStart => 0x0004,
            VmCall::IptStop => 0x0005,
            VmCall::GetRegs => 0x0006,
            VmCall::ListModules => 0x0007,
            VmCall::SnapshotSave => 0x0008,
            VmCall::SnapshotRestore => 0x0009,
            VmCall::FuzzInit => 0x000A,
            VmCall::FuzzSetInput => 0x000B,
            VmCall::FuzzRun => 0x000C,
            VmCall::FuzzCoverage => 0x000D,
            VmCall::FuzzReset => 0x000E,
            VmCall::TtdRecordStart => 0x000F,
            VmCall::TtdRecordStop => 0x0010,
            VmCall::TtdReplay => 0x0011,
            VmCall::Unload => 0x00FF,
            VmCall::Unknown => 0xFFFF,
        }
    }
}
