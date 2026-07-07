//! Runtime CPU capability detection (`CpuCaps`).
//!
//! Probes CPUID at VMM start-up and exposes a single struct that the rest of
//! the crate uses to decide which hardware features are available. This allows
//! the VMM to gracefully degrade on older CPUs (e.g. Ivy Bridge → no Intel PT,
//! no VMFUNC) while running at full capability on Kaby Lake+.
//!
//! All checks are pure CPUID/MSR reads — no side-effects, safe to call at any
//! point after the CPU is in protected/long mode.

use crate::x86;

/// CPU vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    Intel,
    Amd,
    Unknown,
}

/// Detected hardware capabilities for the current logical CPU.
#[derive(Debug, Clone, Copy)]
pub struct CpuCaps {
    /// CPU vendor (Intel / AMD / Unknown).
    pub vendor: Vendor,
    /// CPUID signature (EAX from leaf 1): family/model/stepping.
    pub cpuid_sig: u32,

    // --- Virtualisation ---
    /// Intel VT-x (VMX) supported.
    pub vmx: bool,
    /// AMD-V (SVM) supported and not disabled.
    pub svm: bool,
    /// Extended Page Tables (Intel EPT) or Nested Page Tables (AMD NPT).
    pub ept: bool,
    /// VPID (Virtual Processor Identifier) — TLB tagging without full flush.
    pub vpid: bool,
    /// VMFUNC / EPTP-switching (fast altp2m view switch without VM-exit).
    pub vmfunc: bool,
    /// #VE (Virtualisation Exception, EPT-violation delivered as exception 20).
    pub ve: bool,
    /// INVPCID instruction supported.
    pub invpcid: bool,

    // --- Tracing ---
    /// Intel Processor Trace (Intel PT) — hardware control-flow tracing.
    pub intel_pt: bool,
    /// Branch Trace Store (BTS) — software branch tracing via DS area.
    pub bts: bool,
    /// Last Branch Record depth (LBR entries). 0 = not probed / unavailable.
    pub lbr_depth: u8,

    // --- Security ---
    /// Software Guard Extensions (SGX) supported by CPU.
    pub sgx: bool,
    /// SGX Launch Control (flexible launch policy).
    pub sgx_lc: bool,

    // --- Misc ---
    /// XSAVE/XRSTOR and XSAVES/XRSTORS.
    pub xsaves: bool,
    /// RDTSCP instruction.
    pub rdtscp: bool,
    /// Monitor Trap Flag (MTF) — single-step via VMCS.
    pub mtf: bool,
}

impl CpuCaps {
    /// Probe capabilities of the current CPU via CPUID + MSRs.
    ///
    /// This is safe to call from ring -1 at any time (no side-effects beyond
    /// reading CPUID leaves and MSRs).
    pub fn detect() -> Self {
        let vendor = detect_vendor();
        let (sig, _, _, _) = x86::cpuid(1, 0);

        // CPUID leaf 1 feature bits.
        let (_, _, ecx1, edx1) = x86::cpuid(1, 0);
        let vmx = vendor == Vendor::Intel && (ecx1 & (1 << 5)) != 0;
        let xsave = (ecx1 & (1 << 26)) != 0;
        let rdtscp = (edx1 & (1 << 27)) != 0;

        // CPUID leaf 7, subleaf 0 — structured extended features.
        let (_, ebx7, ecx7, _) = x86::cpuid(7, 0);
        let intel_pt = (ebx7 & (1 << 25)) != 0;
        let sgx = (ebx7 & (1 << 2)) != 0;
        let invpcid = (ebx7 & (1 << 10)) != 0;
        let sgx_lc = (ecx7 & (1 << 30)) != 0;

        // AMD SVM detection (CPUID 0x8000_0001:ECX.SVM[bit 2]).
        let svm = if vendor == Vendor::Amd {
            let (_, _, ecx_ext, _) = x86::cpuid(0x8000_0001, 0);
            (ecx_ext & (1 << 2)) != 0
        } else {
            false
        };

        // Intel VMX secondary proc-based capabilities (via IA32_VMX_PROCBASED_CTLS2).
        let (ept, vpid, vmfunc, ve, xsaves_vmx, mtf) = if vmx {
            detect_vmx_secondary()
        } else {
            (false, false, false, false, false, false)
        };

        // BTS: CPUID leaf 1, EDX bit 21 = Debug Store (DS) architecture.
        let bts = (edx1 & (1 << 21)) != 0;

        // LBR depth heuristic based on CPU family/model.
        let lbr_depth = estimate_lbr_depth(sig);

        CpuCaps {
            vendor,
            cpuid_sig: sig,
            vmx,
            svm,
            ept,
            vpid,
            vmfunc,
            ve,
            invpcid,
            intel_pt,
            bts,
            lbr_depth,
            sgx,
            sgx_lc,
            xsaves: xsave && xsaves_vmx,
            rdtscp,
            mtf,
        }
    }

    /// True if some form of hardware branch tracing is available (PT or BTS).
    #[inline]
    pub fn has_branch_trace(&self) -> bool {
        self.intel_pt || self.bts
    }

    /// True if the fast altp2m path (VMFUNC EPTP-switching) is available.
    /// When false, the VMM must use the slower VM-exit-based EPT view switch.
    #[inline]
    pub fn has_fast_altp2m(&self) -> bool {
        self.vmfunc
    }

    /// Microarchitecture generation name (best-effort, for diagnostics).
    pub fn uarch_name(&self) -> &'static str {
        if self.vendor != Vendor::Intel {
            return if self.vendor == Vendor::Amd { "AMD" } else { "Unknown" };
        }
        let family = ((self.cpuid_sig >> 8) & 0xF) + ((self.cpuid_sig >> 20) & 0xFF);
        let model = ((self.cpuid_sig >> 4) & 0xF) | (((self.cpuid_sig >> 16) & 0xF) << 4);
        if family != 6 {
            return "Intel (non-Core)";
        }
        match model {
            0x3A | 0x3E => "Ivy Bridge",
            0x3C | 0x3F | 0x45 | 0x46 => "Haswell",
            0x3D | 0x47 | 0x4F | 0x56 => "Broadwell",
            0x4E | 0x5E | 0x55 => "Skylake",
            0x8E | 0x9E => "Kaby Lake / Coffee Lake",
            0xA5 | 0xA6 => "Comet Lake",
            0x7E | 0x7D | 0x8D => "Ice Lake",
            0x97 | 0x9A => "Alder Lake",
            0xB7 | 0xBF => "Raptor Lake",
            _ => "Intel (unknown model)",
        }
    }
}

/// Detect CPU vendor from CPUID leaf 0 (EBX-EDX-ECX = "GenuineIntel" / "AuthenticAMD").
fn detect_vendor() -> Vendor {
    let (_, ebx, ecx, edx) = x86::cpuid(0, 0);
    // "GenuineIntel" = EBX=0x756E6547 EDX=0x49656E69 ECX=0x6C65746E
    if ebx == 0x756E_6547 && edx == 0x4965_6E69 && ecx == 0x6C65_746E {
        return Vendor::Intel;
    }
    // "AuthenticAMD" = EBX=0x68747541 EDX=0x69746E65 ECX=0x444D4163
    if ebx == 0x6874_7541 && edx == 0x6974_6E65 && ecx == 0x444D_4163 {
        return Vendor::Amd;
    }
    Vendor::Unknown
}

/// Probe Intel VMX secondary proc-based controls capability MSR.
/// Returns (ept, vpid, vmfunc, ve, xsaves, mtf).
fn detect_vmx_secondary() -> (bool, bool, bool, bool, bool, bool) {
    // IA32_VMX_PROCBASED_CTLS (0x482): bit 31 of allowed-1 (high dword)
    // indicates secondary controls are available.
    let primary_cap = x86::rdmsr(0x482);
    let primary_allowed1 = (primary_cap >> 32) as u32;
    if primary_allowed1 & (1 << 31) == 0 {
        // No secondary controls at all.
        return (false, false, false, false, false, false);
    }

    // IA32_VMX_PROCBASED_CTLS2 (0x48B): allowed-1 bits (high dword).
    let secondary_cap = x86::rdmsr(0x48B);
    let allowed1 = (secondary_cap >> 32) as u32;

    let ept = allowed1 & (1 << 1) != 0;
    let vpid = allowed1 & (1 << 5) != 0;
    let vmfunc = allowed1 & (1 << 13) != 0;
    let ve = allowed1 & (1 << 18) != 0;
    let xsaves = allowed1 & (1 << 20) != 0;

    // MTF (Monitor Trap Flag) is in the primary proc-based controls, bit 27.
    let mtf = primary_allowed1 & (1 << 27) != 0;

    (ept, vpid, vmfunc, ve, xsaves, mtf)
}

/// Estimate LBR depth based on CPU model. The actual depth is not directly
/// queryable via CPUID on most microarchitectures.
fn estimate_lbr_depth(sig: u32) -> u8 {
    let family = ((sig >> 8) & 0xF) + ((sig >> 20) & 0xFF);
    let model = ((sig >> 4) & 0xF) | (((sig >> 16) & 0xF) << 4);
    if family != 6 {
        return 4; // very old or non-Intel
    }
    match model {
        // Nehalem/Westmere: 16 entries
        0x1E | 0x1F | 0x25 | 0x2C | 0x2F => 16,
        // Sandy Bridge / Ivy Bridge: 16 entries
        0x2A | 0x2D | 0x3A | 0x3E => 16,
        // Haswell+: 16 entries (same MSR interface, wider in Skylake+)
        0x3C | 0x3F | 0x45 | 0x46 => 16,
        // Broadwell: 16 entries
        0x3D | 0x47 | 0x4F | 0x56 => 16,
        // Skylake / Kaby Lake / Coffee Lake: 32 entries
        0x4E | 0x5E | 0x55 | 0x8E | 0x9E | 0xA5 | 0xA6 => 32,
        // Ice Lake+: 32 entries
        0x7E | 0x7D | 0x8D | 0x97 | 0x9A | 0xB7 | 0xBF => 32,
        _ => 16, // safe default for unknown Core models
    }
}
