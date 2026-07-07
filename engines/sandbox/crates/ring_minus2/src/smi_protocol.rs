//! SMI communication protocol between ring-0 (MeruKmon) and ring -2 (SMM handler).
//!
//! The protocol uses a physically-contiguous communication buffer that both the
//! ring-0 driver and the SMM handler can access. The driver writes a command into
//! the buffer, triggers an SMI via `OUT 0xB2, <smi_number>`, and the SMM handler
//! reads the command, executes it, writes results back, then returns via RSM.
//!
//! # Wire Format
//!
//! The communication buffer (CommBuffer) layout:
//! ```text
//! Offset  Size  Field
//! 0x00    4     Magic (MERU_SMM_MAGIC = 0x4D455255)
//! 0x04    4     Command ID (SmmCommand enum)
//! 0x08    4     Status (written by SMM handler)
//! 0x0C    4     Payload length (bytes of valid data after header)
//! 0x10    8     Arg0 (command-specific)
//! 0x18    8     Arg1 (command-specific)
//! 0x20    8     Arg2 (command-specific)
//! 0x28    8     Result0 (written by SMM handler)
//! 0x30    8     Result1 (written by SMM handler)
//! 0x38    ...   Variable-length payload (up to COMM_BUFFER_SIZE - 0x38)
//! ```

use serde::{Deserialize, Serialize};

/// Magic value at the start of every CommBuffer. "MERU" in LE.
pub const MERU_SMM_MAGIC: u32 = 0x4D455255;

/// Our chosen Software SMI number. Must not conflict with existing handlers.
/// Range 0x80-0xFE is typically unused on Dell platforms.
pub const MERU_SMI_NUMBER: u8 = 0xBD;

/// Maximum communication buffer size (one 4K page, physically contiguous).
pub const COMM_BUFFER_SIZE: usize = 4096;

/// Header size of the communication buffer.
pub const COMM_HEADER_SIZE: usize = 0x38;

/// Maximum payload that fits after the header.
pub const MAX_PAYLOAD: usize = COMM_BUFFER_SIZE - COMM_HEADER_SIZE;

/// Commands sent from ring-0 to the SMM handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum SmmCommand {
    /// Liveness check. Handler writes MERU_SMM_MAGIC into Result0.
    Ping = 0x0001,

    /// Read physical memory.
    /// Arg0 = physical address, Arg1 = length (up to MAX_PAYLOAD).
    /// Handler writes data into payload, sets Result0 = bytes read.
    ReadPhysical = 0x0010,

    /// Write physical memory.
    /// Arg0 = physical address, Arg1 = length.
    /// Payload contains data to write. Result0 = bytes written.
    WritePhysical = 0x0011,

    /// Read an MSR.
    /// Arg0 = MSR index. Result0 = MSR value (64-bit).
    ReadMsr = 0x0020,

    /// Write an MSR.
    /// Arg0 = MSR index, Arg1 = value to write. Result0 = old value.
    WriteMsr = 0x0021,

    /// Read debug registers (DR0-DR7).
    /// Result0 = DR6, Result1 = DR7. Payload = DR0-DR3 (4 * u64 = 32 bytes).
    ReadDebugRegs = 0x0030,

    /// Write debug registers (stealth hardware breakpoints).
    /// Arg0 = DR index (0-3), Arg1 = value, Arg2 = DR7 mask.
    /// These breakpoints are invisible to the guest because SMM DR state is
    /// separate from the normal execution context.
    WriteDebugReg = 0x0031,

    /// Snapshot guest register state at SMI entry.
    /// Writes the entire SMM save-state map into the payload.
    /// Result0 = size of save-state data.
    GetSaveState = 0x0040,

    /// Verify VMM integrity: read and hash the VMM code pages.
    /// Arg0 = VMM base physical address, Arg1 = VMM size.
    /// Result0 = CRC32 of VMM region, Result1 = SHA256 first 8 bytes.
    VerifyVmmIntegrity = 0x0050,

    /// Scan physical memory for a byte pattern.
    /// Arg0 = start address, Arg1 = length to scan, Arg2 = pattern length.
    /// Payload[0..Arg2] = pattern. Result0 = first match address (0 if not found).
    ScanMemory = 0x0060,

    /// Dump SMRAM info (base, size, lock status).
    /// Result0 = SMRAM base, Result1 = SMRAM size.
    GetSmramInfo = 0x0070,

    /// Install a periodic SMI timer for sampling.
    /// Arg0 = interval in microseconds (0 = disable).
    SetPeriodicSmi = 0x0080,

    /// Query the handler version and capabilities.
    /// Result0 = version, Result1 = capability bitmask.
    GetVersion = 0x00FF,
}

/// Status codes returned by the SMM handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum SmmStatus {
    /// Command executed successfully.
    Ok = 0,
    /// Unknown command ID.
    UnknownCommand = 1,
    /// Invalid argument (e.g., address out of range).
    InvalidArg = 2,
    /// Payload too large for buffer.
    BufferOverflow = 3,
    /// Access denied (e.g., writing to protected region).
    AccessDenied = 4,
    /// Internal error in SMM handler.
    InternalError = 5,
    /// Feature not implemented in this handler version.
    NotImplemented = 6,
}

/// The communication buffer header (on-wire format).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct CommBufferHeader {
    pub magic: u32,
    pub command: u32,
    pub status: u32,
    pub payload_len: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub result0: u64,
    pub result1: u64,
}

impl CommBufferHeader {
    /// Create a new request header.
    pub fn new_request(cmd: SmmCommand, arg0: u64, arg1: u64, arg2: u64) -> Self {
        Self {
            magic: MERU_SMM_MAGIC,
            command: cmd as u32,
            status: 0,
            payload_len: 0,
            arg0,
            arg1,
            arg2,
            result0: 0,
            result1: 0,
        }
    }

    /// Check if this is a valid MERU SMM response.
    pub fn is_valid(&self) -> bool {
        self.magic == MERU_SMM_MAGIC
    }

    /// Get the status as an enum.
    pub fn status_code(&self) -> SmmStatus {
        match self.status {
            0 => SmmStatus::Ok,
            1 => SmmStatus::UnknownCommand,
            2 => SmmStatus::InvalidArg,
            3 => SmmStatus::BufferOverflow,
            4 => SmmStatus::AccessDenied,
            5 => SmmStatus::InternalError,
            _ => SmmStatus::NotImplemented,
        }
    }
}

/// Capability bits returned by GetVersion.
pub mod caps {
    /// Can read arbitrary physical memory.
    pub const READ_PHYS: u64 = 1 << 0;
    /// Can write arbitrary physical memory.
    pub const WRITE_PHYS: u64 = 1 << 1;
    /// Can read/write MSRs.
    pub const MSR_ACCESS: u64 = 1 << 2;
    /// Can set stealth debug registers.
    pub const DEBUG_REGS: u64 = 1 << 3;
    /// Can read SMM save-state.
    pub const SAVE_STATE: u64 = 1 << 4;
    /// Can verify VMM integrity.
    pub const VMM_VERIFY: u64 = 1 << 5;
    /// Can scan physical memory.
    pub const MEM_SCAN: u64 = 1 << 6;
    /// Supports periodic SMI.
    pub const PERIODIC_SMI: u64 = 1 << 7;
}
