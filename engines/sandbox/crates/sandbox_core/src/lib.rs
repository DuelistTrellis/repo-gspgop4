//! `sandbox_core` — the Sandbox engine (plan §5 `engines/sandbox`).
//!
//! Concrete isolation providers (WindowsSandbox, SandboxiePlus, KernelMonitor,
//! Hypervisor) are surfaced to the platform as `meru_core::Engine` plugins and
//! chosen by the "strongest available" auto-selector (D07). Phase 0 wires up the
//! descriptor/auto-select surface and the Process fallback; the OS-specific
//! providers arrive with Phase 2 (WSB/Sandboxie), Phase 6 (ring 0) and Phase 7
//! (ring -1).

pub mod job_object;
pub mod providers;
pub use providers::register;

use meru_abi::{ProviderInfo, Ring};

/// Build the provider descriptors this engine can offer given host capabilities.
/// `caps` fields mirror `meru_abi::HostCaps`.
pub fn descriptors(windows_sandbox: bool, sandboxie: bool, vmx_or_svm: bool) -> Vec<ProviderInfo> {
    vec![
        ProviderInfo {
            kind: "Hypervisor".into(),
            ring: Ring::Hypervisor,
            available: vmx_or_svm && hypervisor::is_available(),
            detail: if vmx_or_svm {
                if hypervisor::is_available() {
                    "ring -1 VMM active (Phase 7)".into()
                } else {
                    "VT-x/AMD-V capable; VMM not yet loaded".into()
                }
            } else {
                "no hardware virtualization on this CPU".into()
            },
        },
        ProviderInfo {
            kind: "SnapshotFuzz".into(),
            ring: Ring::Hypervisor,
            available: vmx_or_svm && snapshot_fuzz::is_available(),
            detail: if vmx_or_svm && snapshot_fuzz::is_available() {
                "snapshot-fuzzing / TTD active (Phase 8)".into()
            } else {
                "requires the ring -1 VMM (Phase 7) + VT-x".into()
            },
        },
        ProviderInfo {
            kind: "KernelMonitor".into(),
            ring: Ring::Kernel,
            available: false,
            detail: "ring-0 driver lands in Phase 6".into(),
        },
        ProviderInfo {
            kind: "WindowsSandbox".into(),
            ring: Ring::User,
            available: windows_sandbox,
            detail: "Phase 2 (.wsb one-shot)".into(),
        },
        ProviderInfo {
            kind: "SandboxiePlus".into(),
            ring: Ring::User,
            available: sandboxie,
            detail: "Phase 2 (COW box)".into(),
        },
        ProviderInfo {
            kind: "Process".into(),
            ring: Ring::User,
            available: true,
            detail: "always available (weak isolation)".into(),
        },
        // Phase 9: Emulation provider (IL micro-emu always available).
        emu_core::descriptor(),
        // Phase 10: Cloud providers (Cape / AnyRun — remote, explicit-only).
        cloud_providers::descriptors()[0].clone(),
        cloud_providers::descriptors()[1].clone(),
    ]
}

/// The strongest provider kind available, by the platform preference order.
pub fn strongest(available: &[ProviderInfo]) -> Option<String> {
    meru_core::auto_select(available).map(|p| p.kind.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strongest_prefers_wsb_over_process() {
        let d = descriptors(true, false, true);
        assert_eq!(strongest(&d).as_deref(), Some("WindowsSandbox"));
    }

    #[test]
    fn strongest_is_process_when_nothing_else() {
        let d = descriptors(false, false, false);
        assert_eq!(strongest(&d).as_deref(), Some("Process"));
    }
}
