//! SMM capability detection and ring-0 → ring -2 bridge.
//!
//! This module provides the ring-0/ring-3 interface for communicating with the
//! SMM handler. The ring-0 driver allocates a physical communication buffer,
//! writes commands into it, triggers an SMI, and reads back results.

use serde::{Deserialize, Serialize};
use crate::smi_protocol::MERU_SMI_NUMBER;

/// High-level interface to the ring -2 SMM handler.
///
/// This struct is used by the ring-0 bridge (or ring-3 via IOCTL) to
/// communicate with our SMI handler running in SMRAM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmmBridge {
    /// Physical address of the communication buffer.
    pub comm_buffer_pa: u64,
    /// Virtual address of the communication buffer (kernel VA).
    pub comm_buffer_va: u64,
    /// SMI number our handler is registered on.
    pub smi_number: u8,
    /// Whether the handler has been verified as alive (PING responded).
    pub handler_alive: bool,
    /// Capability bitmask from the handler.
    pub capabilities: u64,
    /// Handler version.
    pub version: u32,
}

impl SmmBridge {
    /// Create a new bridge (pre-initialization state).
    pub fn new() -> Self {
        Self {
            comm_buffer_pa: 0,
            comm_buffer_va: 0,
            smi_number: MERU_SMI_NUMBER,
            handler_alive: false,
            capabilities: 0,
            version: 0,
        }
    }

    /// Check if ring -2 is available on this system.
    /// Returns true if:
    /// 1. The DXE driver was loaded during boot
    /// 2. The SMI handler responds to PING
    pub fn is_available(&self) -> bool {
        self.handler_alive
    }

    /// The set of operations supported by the SMM handler.
    pub fn supported_operations(&self) -> Vec<&'static str> {
        use crate::smi_protocol::caps;
        let mut ops = Vec::new();
        if self.capabilities & caps::READ_PHYS != 0 {
            ops.push("read_physical_memory");
        }
        if self.capabilities & caps::WRITE_PHYS != 0 {
            ops.push("write_physical_memory");
        }
        if self.capabilities & caps::MSR_ACCESS != 0 {
            ops.push("read_write_msr");
        }
        if self.capabilities & caps::DEBUG_REGS != 0 {
            ops.push("stealth_debug_registers");
        }
        if self.capabilities & caps::SAVE_STATE != 0 {
            ops.push("smm_save_state");
        }
        if self.capabilities & caps::VMM_VERIFY != 0 {
            ops.push("vmm_integrity_check");
        }
        if self.capabilities & caps::MEM_SCAN != 0 {
            ops.push("physical_memory_scan");
        }
        if self.capabilities & caps::PERIODIC_SMI != 0 {
            ops.push("periodic_sampling");
        }
        ops
    }
}

/// Ring -2 status for the EngineInfo reporting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingMinus2Status {
    /// Whether the DXE driver is installed (detected via NVram or ESP scan).
    pub dxe_driver_installed: bool,
    /// Whether the SMI handler is responsive.
    pub handler_responsive: bool,
    /// Handler version string.
    pub version: String,
    /// Supported capabilities.
    pub capabilities: Vec<String>,
    /// SMRAM base address (if known).
    pub smram_base: Option<u64>,
    /// SMRAM size (if known).
    pub smram_size: Option<u64>,
    /// Platform notes.
    pub notes: Vec<String>,
}

impl RingMinus2Status {
    /// Build a status report for a system where ring -2 is not deployed.
    pub fn not_deployed() -> Self {
        Self {
            dxe_driver_installed: false,
            handler_responsive: false,
            version: String::new(),
            capabilities: Vec::new(),
            smram_base: None,
            smram_size: None,
            notes: vec![
                "DXE driver not installed. Deploy MeruSmmDxe.efi to ESP.".into(),
            ],
        }
    }

    /// Build a status for the Dell Inspiron 7577 (known platform).
    pub fn dell_inspiron_7577_prospect() -> Self {
        Self {
            dxe_driver_installed: false,
            handler_responsive: false,
            version: String::new(),
            capabilities: vec![
                "read_physical_memory".into(),
                "write_physical_memory".into(),
                "read_write_msr".into(),
                "stealth_debug_registers".into(),
                "smm_save_state".into(),
                "vmm_integrity_check".into(),
                "physical_memory_scan".into(),
            ],
            smram_base: None,
            smram_size: None,
            notes: vec![
                "Platform: Dell Inspiron 7577 (Kaby Lake, HM175)".into(),
                "Secure Boot: OFF — DXE driver can be loaded from ESP".into(),
                "BIOS Guard: ON — SPI flash modification blocked".into(),
                "Recommended: Install via UEFI Shell or DriverOrder NVRAM".into(),
                "139 existing SMM modules detected in firmware".into(),
                "SMM_CORE present — full SMM infrastructure available".into(),
            ],
        }
    }
}

/// Pseudo-code for the ring-0 driver's SMI triggering path.
///
/// This documents what the MeruKmon driver must do to invoke ring -2:
/// ```text
/// 1. Allocate physically-contiguous page (MmAllocateContiguousMemory / dma_alloc_coherent)
/// 2. Write CommBufferHeader into that page:
///    - magic = MERU_SMM_MAGIC
///    - command = <desired command>
///    - arg0/arg1/arg2 = <parameters>
/// 3. Store physical address of buffer in a known location (e.g., CMOS or fixed MSR)
///    OR: write PA into EAX before triggering SMI (platform-specific)
/// 4. Execute: OUT 0xB2, MERU_SMI_NUMBER  (triggers SMI#)
/// 5. CPU enters SMM → our handler reads buffer → executes → writes results → RSM
/// 6. Read back: status, result0, result1, payload from the comm buffer
/// ```
pub const RING0_SMI_TRIGGER_PSEUDOCODE: &str = r#"
// Windows (WDM driver):
PHYSICAL_ADDRESS pa;
PVOID va = MmAllocateContiguousMemory(COMM_BUFFER_SIZE, pa_limit);
pa = MmGetPhysicalAddress(va);

PMERU_COMM_HEADER hdr = (PMERU_COMM_HEADER)va;
hdr->Magic = MERU_SMM_MAGIC;
hdr->Command = CMD_PING;
// ... set args ...

// Store PA for handler (option: use ACPI NVS or IA32_SMBASE-relative)
// On Dell Inspiron 7577, we pass PA via EAX (register-based convention)
__outbyte(0xB2, MERU_SMI_NUMBER);  // Trigger SMI

// After RSM, read results:
if (hdr->Status == STATUS_OK) {
    result = hdr->Result0;
}

// Linux (kernel module):
void *va = dma_alloc_coherent(dev, COMM_BUFFER_SIZE, &dma_handle, GFP_KERNEL);
struct meru_comm_header *hdr = (struct meru_comm_header *)va;
hdr->magic = MERU_SMM_MAGIC;
hdr->command = CMD_PING;

outb(MERU_SMI_NUMBER, 0xB2);  // Trigger SMI

if (hdr->status == STATUS_OK) {
    result = hdr->result0;
}
"#;
