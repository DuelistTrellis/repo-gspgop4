//! SMM (Ring -2) bridge — user-mode interface to trigger SMI and communicate
//! with our handler in SMRAM via the CommBuffer protocol.
//!
//! Communication path:
//!   Ring 3 (this code) → Ring 0 (MeruKmon driver) → Ring -2 (SMM handler)
//!
//! The driver provides an IOCTL that:
//! 1. Writes the CommBuffer physical address + command to a known location
//! 2. Executes `OUT 0xB2, <smi_number>` (triggers Software SMI)
//! 3. Waits for the SMM handler to write the response
//! 4. Copies the response back to user-mode
//!
//! On Linux: ioctl(/dev/meru_kmon, IOCTL_TRIGGER_SMI, &smi_request)
//! On Windows: DeviceIoControl(\\.\MeruKmon, IOCTL_TRIGGER_SMI, &smi_request, ...)

use serde::{Deserialize, Serialize};

/// SMI trigger request sent to the kernel driver.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SmiRequest {
    /// SMI number to trigger (written to AL before OUT 0xB2).
    pub smi_number: u8,
    /// Command ID (written to CommBuffer header).
    pub command: u8,
    /// Argument 0 (e.g. physical address for ReadPhysical).
    pub arg0: u64,
    /// Argument 1 (e.g. size for ReadPhysical).
    pub arg1: u64,
    /// Argument 2 (reserved).
    pub arg2: u64,
}

/// SMI response from the kernel driver (read from CommBuffer after SMI).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SmiResponse {
    /// Status code from SMM handler.
    pub status: u8,
    /// Result value 0.
    pub result0: u64,
    /// Result value 1.
    pub result1: u64,
    /// Payload length (for bulk reads).
    pub payload_len: u32,
}

/// High-level SMM operations available via the bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmmBridge {
    /// SMI number registered by our handler.
    pub smi_number: u8,
    /// Whether the handler has been confirmed alive.
    pub handler_alive: bool,
    /// Handler version (from Ping response).
    pub version: u32,
    /// Capability bitmask (from Ping response).
    pub capabilities: u32,
}

/// Command IDs matching ring_minus2::smi_protocol::SmmCommand.
pub mod smm_cmd {
    pub const PING: u8 = 0x00;
    pub const READ_PHYSICAL: u8 = 0x01;
    pub const WRITE_PHYSICAL: u8 = 0x02;
    pub const READ_MSR: u8 = 0x03;
    pub const WRITE_MSR: u8 = 0x04;
    pub const READ_DEBUG_REGS: u8 = 0x05;
    pub const WRITE_DEBUG_REG: u8 = 0x06;
    pub const GET_SAVE_STATE: u8 = 0x07;
    pub const VERIFY_VMM: u8 = 0x08;
    pub const SCAN_MEMORY: u8 = 0x09;
    pub const GET_SMRAM_INFO: u8 = 0x0A;
    pub const SET_PERIODIC: u8 = 0x0B;
    pub const GET_VERSION: u8 = 0x0C;
}

/// IOCTL code for SMI triggering (added to existing MeruKmon IOCTL surface).
pub mod smm_ioctl {
    /// Trigger a software SMI with CommBuffer data exchange.
    /// Input: SmiRequest, Output: SmiResponse + optional payload.
    pub const TRIGGER_SMI: u32 = 0x0010;
    /// Allocate a physically-contiguous CommBuffer (returns PA).
    pub const ALLOC_COMM_BUFFER: u32 = 0x0011;
    /// Free a previously allocated CommBuffer.
    pub const FREE_COMM_BUFFER: u32 = 0x0012;
    /// Read SMRR MSRs to determine SMRAM location.
    pub const GET_SMRAM_RANGE: u32 = 0x0013;
}

impl SmmBridge {
    /// Default bridge configuration for Dell Inspiron 7577.
    pub fn dell_inspiron_7577() -> Self {
        Self {
            smi_number: 0xBD,
            handler_alive: false,
            version: 0,
            capabilities: 0,
        }
    }

    /// Construct a Ping request.
    pub fn ping_request(&self) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::PING,
            arg0: 0,
            arg1: 0,
            arg2: 0,
        }
    }

    /// Construct a ReadPhysical request.
    pub fn read_physical_request(&self, address: u64, size: u32) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::READ_PHYSICAL,
            arg0: address,
            arg1: size as u64,
            arg2: 0,
        }
    }

    /// Construct a ReadMsr request.
    pub fn read_msr_request(&self, msr_number: u32) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::READ_MSR,
            arg0: msr_number as u64,
            arg1: 0,
            arg2: 0,
        }
    }

    /// Construct a WriteMsr request.
    pub fn write_msr_request(&self, msr_number: u32, value: u64) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::WRITE_MSR,
            arg0: msr_number as u64,
            arg1: value,
            arg2: 0,
        }
    }

    /// Construct a SetDebugRegister request (stealth HW breakpoint).
    pub fn set_breakpoint_request(&self, dr_index: u8, address: u64) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::WRITE_DEBUG_REG,
            arg0: dr_index as u64,
            arg1: address,
            arg2: 0,
        }
    }

    /// Construct a VerifyVMM request.
    pub fn verify_vmm_request(&self, vmm_base: u64, expected_hash: u64) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::VERIFY_VMM,
            arg0: vmm_base,
            arg1: expected_hash,
            arg2: 0,
        }
    }

    /// Construct a GetSmramInfo request.
    pub fn get_smram_info_request(&self) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::GET_SMRAM_INFO,
            arg0: 0,
            arg1: 0,
            arg2: 0,
        }
    }

    /// Construct a SetPeriodic request.
    pub fn set_periodic_request(&self, interval_us: u32, enable: bool) -> SmiRequest {
        SmiRequest {
            smi_number: self.smi_number,
            command: smm_cmd::SET_PERIODIC,
            arg0: interval_us as u64,
            arg1: if enable { 1 } else { 0 },
            arg2: 0,
        }
    }
}
