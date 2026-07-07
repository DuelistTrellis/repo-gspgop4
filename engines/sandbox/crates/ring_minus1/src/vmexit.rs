//! Backend-independent VM-exit dispatch. Given a normalised [`ExitReason`] it
//! services CPUID (with anti-detection masking, D10/D24), MSR access, the MeruVMM
//! hypercall surface (§8.3), and nested-paging faults that drive the altp2m
//! split-view. It never assumes Intel vs AMD — that lives behind [`CpuVirt`].

use crate::altp2m::Altp2m;
use crate::cpu::{CpuVirt, ExitAction, ExitReason, FrameAllocator, GuestRegs};
use crate::fuzz::FuzzSession;
use crate::ipt::Ipt;
use crate::snapshot::{Snapshot, SnapshotStore};
use crate::ttd::Ttd;
use crate::vmcall::{self, VmCall};
use crate::x86;

/// Everything the dispatcher may touch, bundled so the generic entry point stays
/// simple. Lifetimes tie the borrows to one exit-handling call.
pub struct ExitCtx<'a> {
    pub altp2m: &'a mut Altp2m,
    pub ipt: &'a mut Ipt,
    pub snapshots: &'a mut SnapshotStore,
    pub fuzz: &'a mut FuzzSession,
    pub ttd: &'a mut Ttd,
    pub frames: &'a mut dyn FrameAllocator,
    /// Set true once a hypercall asks the VMM to unload.
    pub unload_requested: bool,
}

/// Handle one exit and decide how to resume. `regs` are the live guest GPRs.
pub fn dispatch<C: CpuVirt>(
    cpu: &mut C,
    regs: &mut GuestRegs,
    reason: ExitReason,
    ctx: &mut ExitCtx,
) -> ExitAction {
    match reason {
        ExitReason::Cpuid => {
            handle_cpuid(regs);
            cpu.advance_rip();
            ExitAction::Resume
        }
        ExitReason::Msr { write } => {
            // Transparent pass-through: the guest OS keeps working. rcx=MSR index.
            let msr = regs.rcx as u32;
            if write {
                let val = ((regs.rdx as u64) << 32) | (regs.rax & 0xFFFF_FFFF);
                x86::wrmsr(msr, val);
            } else {
                let val = x86::rdmsr(msr);
                regs.rax = val & 0xFFFF_FFFF;
                regs.rdx = val >> 32;
            }
            cpu.advance_rip();
            ExitAction::Resume
        }
        ExitReason::VmCall => {
            let action = handle_vmcall(cpu, regs, ctx);
            cpu.advance_rip();
            action
        }
        ExitReason::NestedPageFault { gpa, exec } => {
            if exec {
                // Instruction fetch into a hooked page → flip to the exec view so
                // the shadow (patched) bytes run, then retry without advancing.
                if ctx.altp2m.hook_for(gpa).is_some() {
                    if let Some(root) = ctx.altp2m.switch(1) {
                        cpu.set_nested_root(root);
                    }
                }
            } else {
                // Data read/write of a hooked page → ensure the read view (bytes
                // the guest expects to see) is active for self-checks.
                if let Some(root) = ctx.altp2m.switch(0) {
                    cpu.set_nested_root(root);
                }
            }
            ExitAction::Retry
        }
        ExitReason::TripleFault => ExitAction::Unload,
        // CR access / external interrupts / XSETBV / everything else: resume.
        _ => ExitAction::Resume,
    }
}

/// Mask the hypervisor-present bit so naive anti-VM checks see bare metal (D10),
/// while leaving real feature bits intact.
fn handle_cpuid(regs: &mut GuestRegs) {
    let leaf = regs.rax as u32;
    let subleaf = regs.rcx as u32;
    let (mut a, b, mut c, d) = x86::cpuid(leaf, subleaf);
    if leaf == 1 {
        // Clear ECX.bit31 (hypervisor present).
        c &= !(1 << 31);
    }
    if leaf == 0x4000_0000 {
        // Hypervisor CPUID range: report none.
        a = 0;
        c = 0;
    }
    regs.rax = a as u64;
    regs.rbx = b as u64;
    regs.rcx = c as u64;
    regs.rdx = d as u64;
}

fn handle_vmcall<C: CpuVirt>(cpu: &mut C, regs: &mut GuestRegs, ctx: &mut ExitCtx) -> ExitAction {
    let cmd = VmCall::from_u64(regs.rax);
    let (mut status, mut payload) = (vmcall::VMCALL_OK, 0u64);
    let mut action = ExitAction::Resume;

    match cmd {
        VmCall::Ping => {
            payload = vmcall::VMCALL_MAGIC;
        }
        VmCall::SwitchEptp => {
            match ctx.altp2m.switch(regs.rcx as usize) {
                Some(root) => cpu.set_nested_root(root),
                None => status = vmcall::VMCALL_ERR_ARG,
            }
        }
        VmCall::SetEptHook => {
            // rcx = target gpa, rdx = shadow frame gpa; install into view 1.
            if ctx.altp2m.add_view(ctx.frames, 512).is_err() && ctx.altp2m.active_root().is_none() {
                status = vmcall::VMCALL_ERR_UNSUPPORTED;
            } else if ctx
                .altp2m
                .install_hook(ctx.frames, 1, regs.rcx, regs.rdx)
                .is_err()
            {
                status = vmcall::VMCALL_ERR_UNSUPPORTED;
            }
        }
        VmCall::IptStart => {
            if !ctx.ipt.start(regs.rcx) {
                status = vmcall::VMCALL_ERR_UNSUPPORTED;
            }
        }
        VmCall::IptStop => {
            payload = ctx.ipt.stop();
        }
        VmCall::GetRegs => {
            // Caller receives the GPR block via the payload pointer contract; here
            // we simply confirm liveness (full copy is done by the ring-0 anchor
            // that owns the shared buffer).
            payload = regs.rbx ^ regs.rcx;
        }
        VmCall::SnapshotSave => {
            let snap = Snapshot {
                regs: *regs,
                rip: cpu.guest_rip(),
                rsp: 0,
                rflags: 0,
                cr3: x86::read_cr3(),
                valid: true,
            };
            if !ctx.snapshots.save(regs.rcx as usize, snap) {
                status = vmcall::VMCALL_ERR_ARG;
            }
        }
        VmCall::SnapshotRestore => match ctx.snapshots.restore(regs.rcx as usize) {
            Some(snap) => {
                *regs = snap.regs;
            }
            None => status = vmcall::VMCALL_ERR_ARG,
        },
        VmCall::FuzzInit => {
            // rcx = snapshot slot, rdx = input_gva:48 | exit_budget:16.
            let slot = regs.rcx as usize;
            let input_gva = regs.rdx & 0x0000_FFFF_FFFF_FFFF;
            let budget = (regs.rdx >> 48) as u32;
            if ctx.snapshots.restore(slot).is_none() {
                status = vmcall::VMCALL_ERR_ARG;
            } else {
                ctx.fuzz.init(slot, input_gva, budget);
            }
        }
        VmCall::FuzzSetInput => {
            // rcx = boundary return RIP, rdx = input length cap.
            if !ctx.fuzz.set_input(regs.rcx, regs.rdx) {
                status = vmcall::VMCALL_ERR_UNSUPPORTED;
            }
        }
        VmCall::FuzzRun => {
            // Restore the armed snapshot; the anchor has already staged the
            // mutated input at the configured GVA. The actual guest re-entry and
            // boundary detection are driven by the run loop, which reports the
            // outcome back through this session; here we (re)prime the iteration.
            payload = handle_fuzz_run(regs, ctx);
            if payload == crate::fuzz::FuzzOutcome::Error.as_u64() {
                status = vmcall::VMCALL_ERR_ARG;
            }
        }
        VmCall::FuzzCoverage => {
            payload = ctx.fuzz.new_edge_count() as u64;
        }
        VmCall::FuzzReset => {
            ctx.fuzz.reset();
        }
        VmCall::TtdRecordStart => {
            ctx.ttd.record_start(regs.rcx as usize);
        }
        VmCall::TtdRecordStop => {
            payload = ctx.ttd.record_stop() as u64;
        }
        VmCall::TtdReplay => match ctx.ttd.frame(regs.rcx as usize) {
            Some(frame) => {
                *regs = frame.regs;
                payload = frame.rip;
            }
            None => status = vmcall::VMCALL_ERR_ARG,
        },
        VmCall::DumpPage | VmCall::ListModules => {
            // Serviced cooperatively with the ring-0 anchor (it owns the shared
            // output frame); the VMM just acknowledges.
            status = vmcall::VMCALL_OK;
        }
        VmCall::Unload => {
            ctx.unload_requested = true;
            action = ExitAction::Unload;
        }
        VmCall::Unknown => {
            status = vmcall::VMCALL_ERR_UNKNOWN;
        }
    }

    regs.rax = status;
    regs.rdx = payload;
    action
}

/// Restore the armed snapshot and prime a fresh fuzz iteration. The guest is
/// rewound to the saved register state; the anchor has already placed the mutated
/// input at the configured GVA. Returns the [`crate::fuzz::FuzzOutcome`] code:
/// `Normal` once primed, `Error` if the session is not armed or the slot is bad.
fn handle_fuzz_run(regs: &mut GuestRegs, ctx: &mut ExitCtx) -> u64 {
    if !ctx.fuzz.is_armed() {
        return crate::fuzz::FuzzOutcome::Error.as_u64();
    }
    match ctx.snapshots.restore(ctx.fuzz.snapshot_slot()) {
        Some(snap) => {
            *regs = snap.regs;
            ctx.fuzz.begin_iteration();
            crate::fuzz::FuzzOutcome::Normal.as_u64()
        }
        None => crate::fuzz::FuzzOutcome::Error.as_u64(),
    }
}
