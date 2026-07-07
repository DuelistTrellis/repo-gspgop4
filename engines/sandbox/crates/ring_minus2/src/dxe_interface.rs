//! UEFI DXE driver interface definitions for the ring -2 SMI handler.
//!
//! This module defines the structures and constants needed to build a UEFI DXE
//! driver that registers our custom SMI handler. The driver must be loaded during
//! the DXE phase (before ExitBootServices) and will register itself via the
//! `EFI_SMM_SW_DISPATCH2_PROTOCOL`.
//!
//! # Build Requirements
//!
//! The DXE driver is built as a standalone PE32+ UEFI image using either:
//! - EDK2 (C): standard UEFI development kit
//! - uefi-rs (Rust): `#![no_std]` + `#![no_main]` with UEFI target
//!
//! # Deployment on Dell Inspiron 7577
//!
//! Since Secure Boot is disabled, the driver can be loaded from the EFI System
//! Partition by adding its path to the `DriverOrder` NVRAM variable, or by
//! placing it in `\EFI\drivers\` and using a UEFI Shell `load` command.

use serde::{Deserialize, Serialize};

/// UEFI protocol GUIDs needed for SMI handler registration.
pub mod guids {
    /// EFI_SMM_SW_DISPATCH2_PROTOCOL_GUID
    /// Used to register a software SMI handler with a specific SMI number.
    pub const SMM_SW_DISPATCH2: &str = "18A3C6DC-5EEA-48C8-A1C1-B53389F98999";

    /// EFI_SMM_BASE2_PROTOCOL_GUID
    /// Provides InSmm() check and SMM communication services.
    pub const SMM_BASE2: &str = "F4CCBFB7-F6E0-47FD-9DD4-10A8F150C191";

    /// EFI_SMM_SYSTEM_TABLE2_GUID
    /// The SMM System Table, analogous to the regular EFI System Table but for SMM.
    pub const SMM_SYSTEM_TABLE2: &str = "8B01E5B6-4F19-46E8-AB93-1C53671B90CC";

    /// EFI_SMM_CPU_PROTOCOL_GUID
    /// Access to CPU save-state during SMM.
    pub const SMM_CPU: &str = "EB346B97-975F-4A9F-8B22-F8E92BB3D569";

    /// EFI_SMM_ACCESS2_PROTOCOL_GUID
    /// SMRAM region management.
    pub const SMM_ACCESS2: &str = "C2702B74-800C-4131-8746-8FB5B89CE4AC";

    /// Our custom DXE driver GUID (chosen to not conflict with Dell modules).
    pub const MERU_SMM_DXE_DRIVER: &str = "4D455255-4458-4500-5349-4D4953554D4D";
    // "MERU" "DXE" \0 "SI" "MISUMM" in hex
}

/// DXE driver entry point prototype (for documentation/code generation).
///
/// ```c
/// EFI_STATUS EFIAPI MeruSmmDxeEntry(
///     IN EFI_HANDLE        ImageHandle,
///     IN EFI_SYSTEM_TABLE *SystemTable
/// );
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DxeDriverSpec {
    /// Driver GUID.
    pub guid: String,
    /// Human-readable name.
    pub name: String,
    /// Target SMI number to register (0xBD for Meru).
    pub smi_number: u8,
    /// Whether to register for periodic timer SMI as well.
    pub periodic_smi: bool,
    /// Communication buffer physical address (set at runtime).
    pub comm_buffer_pa: u64,
    /// SMRAM region where handler code will reside.
    pub handler_smram_base: u64,
    /// Handler code size.
    pub handler_size: u32,
}

impl Default for DxeDriverSpec {
    fn default() -> Self {
        Self {
            guid: guids::MERU_SMM_DXE_DRIVER.into(),
            name: "MeruSmmDxeDriver".into(),
            smi_number: super::smi_protocol::MERU_SMI_NUMBER,
            periodic_smi: false,
            comm_buffer_pa: 0,
            handler_smram_base: 0,
            handler_size: 0,
        }
    }
}

/// Template for the DXE driver C source (EDK2-compatible).
/// This generates the skeleton that can be compiled with EDK2.
pub fn generate_dxe_driver_source(spec: &DxeDriverSpec) -> String {
    format!(
        r#"/** MeruDevTools Ring -2 DXE Driver
 *
 * Registers a Software SMI handler (number 0x{smi_num:02X}) via
 * EFI_SMM_SW_DISPATCH2_PROTOCOL. The handler provides ring -2
 * services to the ring-0 MeruKmon driver.
 *
 * Build: EDK2 with MdePkg/MdeModulePkg
 * Target: x64 UEFI DXE_SMM_DRIVER
 * Deploy: EFI System Partition + DriverOrder NVRAM variable
 */

#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/SmmServicesTableLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Protocol/SmmSwDispatch2.h>

#define MERU_SMM_MAGIC    0x4D455255
#define MERU_SMI_NUMBER   0x{smi_num:02X}
#define COMM_BUFFER_SIZE  4096

// Communication buffer header (must match ring_minus2::smi_protocol::CommBufferHeader)
#pragma pack(1)
typedef struct {{
    UINT32 Magic;
    UINT32 Command;
    UINT32 Status;
    UINT32 PayloadLen;
    UINT64 Arg0;
    UINT64 Arg1;
    UINT64 Arg2;
    UINT64 Result0;
    UINT64 Result1;
}} MERU_COMM_HEADER;
#pragma pack()

// Commands
#define CMD_PING            0x0001
#define CMD_READ_PHYSICAL   0x0010
#define CMD_WRITE_PHYSICAL  0x0011
#define CMD_READ_MSR        0x0020
#define CMD_WRITE_MSR       0x0021
#define CMD_READ_DEBUG_REGS 0x0030
#define CMD_WRITE_DEBUG_REG 0x0031
#define CMD_GET_SAVE_STATE  0x0040
#define CMD_VERIFY_VMM      0x0050
#define CMD_SCAN_MEMORY     0x0060
#define CMD_GET_SMRAM_INFO  0x0070
#define CMD_GET_VERSION     0x00FF

// Status codes
#define STATUS_OK              0
#define STATUS_UNKNOWN_CMD     1
#define STATUS_INVALID_ARG     2
#define STATUS_BUFFER_OVERFLOW 3
#define STATUS_ACCESS_DENIED   4
#define STATUS_INTERNAL_ERROR  5

// Handler version
#define HANDLER_VERSION  0x00010000  // 1.0.0

// Capability bitmask
#define CAP_READ_PHYS   (1ULL << 0)
#define CAP_WRITE_PHYS  (1ULL << 1)
#define CAP_MSR_ACCESS  (1ULL << 2)
#define CAP_DEBUG_REGS  (1ULL << 3)
#define CAP_SAVE_STATE  (1ULL << 4)
#define CAP_VMM_VERIFY  (1ULL << 5)
#define CAP_MEM_SCAN    (1ULL << 6)

STATIC EFI_SMM_SW_DISPATCH2_PROTOCOL *mSwDispatch;
STATIC EFI_HANDLE                     mSwHandle;
STATIC MERU_COMM_HEADER              *mCommBuffer;

/**
 * The SMI handler. Executes in ring -2 (SMM) context.
 * Called when ring-0 issues OUT 0xB2, MERU_SMI_NUMBER.
 */
EFI_STATUS
EFIAPI
MeruSmiHandler(
    IN EFI_HANDLE  DispatchHandle,
    IN CONST VOID *Context         OPTIONAL,
    IN OUT VOID   *CommBuffer      OPTIONAL,
    IN OUT UINTN  *CommBufferSize  OPTIONAL
    )
{{
    // Validate comm buffer
    if (mCommBuffer == NULL || mCommBuffer->Magic != MERU_SMM_MAGIC) {{
        return EFI_SUCCESS;  // Spurious SMI, ignore
    }}

    switch (mCommBuffer->Command) {{
    case CMD_PING:
        mCommBuffer->Result0 = MERU_SMM_MAGIC;
        mCommBuffer->Status = STATUS_OK;
        break;

    case CMD_READ_PHYSICAL: {{
        UINT64 Addr = mCommBuffer->Arg0;
        UINT32 Len  = (UINT32)mCommBuffer->Arg1;
        UINT8 *Payload = (UINT8*)mCommBuffer + sizeof(MERU_COMM_HEADER);
        if (Len > COMM_BUFFER_SIZE - sizeof(MERU_COMM_HEADER)) {{
            mCommBuffer->Status = STATUS_BUFFER_OVERFLOW;
            break;
        }}
        CopyMem(Payload, (VOID*)(UINTN)Addr, Len);
        mCommBuffer->PayloadLen = Len;
        mCommBuffer->Result0 = Len;
        mCommBuffer->Status = STATUS_OK;
        break;
    }}

    case CMD_WRITE_PHYSICAL: {{
        UINT64 Addr = mCommBuffer->Arg0;
        UINT32 Len  = (UINT32)mCommBuffer->Arg1;
        UINT8 *Payload = (UINT8*)mCommBuffer + sizeof(MERU_COMM_HEADER);
        if (Len > COMM_BUFFER_SIZE - sizeof(MERU_COMM_HEADER)) {{
            mCommBuffer->Status = STATUS_BUFFER_OVERFLOW;
            break;
        }}
        CopyMem((VOID*)(UINTN)Addr, Payload, Len);
        mCommBuffer->Result0 = Len;
        mCommBuffer->Status = STATUS_OK;
        break;
    }}

    case CMD_READ_MSR: {{
        UINT32 MsrIdx = (UINT32)mCommBuffer->Arg0;
        mCommBuffer->Result0 = AsmReadMsr64(MsrIdx);
        mCommBuffer->Status = STATUS_OK;
        break;
    }}

    case CMD_WRITE_MSR: {{
        UINT32 MsrIdx = (UINT32)mCommBuffer->Arg0;
        UINT64 OldVal = AsmReadMsr64(MsrIdx);
        AsmWriteMsr64(MsrIdx, mCommBuffer->Arg1);
        mCommBuffer->Result0 = OldVal;
        mCommBuffer->Status = STATUS_OK;
        break;
    }}

    case CMD_GET_SMRAM_INFO: {{
        // TSEG base from MSR 0x9A (IA32_SMRR_PHYSBASE) if available
        mCommBuffer->Result0 = AsmReadMsr64(0x1F2); // MSR_SMM_MCA_BASE (approximation)
        mCommBuffer->Result1 = 0;  // Size determined by SMRR mask
        mCommBuffer->Status = STATUS_OK;
        break;
    }}

    case CMD_GET_VERSION:
        mCommBuffer->Result0 = HANDLER_VERSION;
        mCommBuffer->Result1 = CAP_READ_PHYS | CAP_WRITE_PHYS | CAP_MSR_ACCESS |
                               CAP_DEBUG_REGS | CAP_SAVE_STATE | CAP_VMM_VERIFY |
                               CAP_MEM_SCAN;
        mCommBuffer->Status = STATUS_OK;
        break;

    default:
        mCommBuffer->Status = STATUS_UNKNOWN_CMD;
        break;
    }}

    return EFI_SUCCESS;
}}

/**
 * DXE driver entry point.
 * Called by firmware during DXE phase, before ExitBootServices.
 */
EFI_STATUS
EFIAPI
MeruSmmDxeEntry(
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE *SystemTable
    )
{{
    EFI_STATUS Status;
    EFI_SMM_SW_REGISTER_CONTEXT SwContext;

    // Locate the SW SMI Dispatch protocol
    Status = gSmst->SmmLocateProtocol(
        &gEfiSmmSwDispatch2ProtocolGuid,
        NULL,
        (VOID**)&mSwDispatch
    );
    if (EFI_ERROR(Status)) {{
        return Status;
    }}

    // Allocate communication buffer in SMRAM (physically contiguous)
    Status = gSmst->SmmAllocatePool(
        EfiRuntimeServicesData,
        COMM_BUFFER_SIZE,
        (VOID**)&mCommBuffer
    );
    if (EFI_ERROR(Status)) {{
        return Status;
    }}
    ZeroMem(mCommBuffer, COMM_BUFFER_SIZE);

    // Register our SMI handler on the chosen SW SMI number
    SwContext.SwSmiInputValue = MERU_SMI_NUMBER;
    Status = mSwDispatch->Register(
        mSwDispatch,
        MeruSmiHandler,
        &SwContext,
        &mSwHandle
    );

    if (!EFI_ERROR(Status)) {{
        DEBUG((DEBUG_INFO, "[MeruSMM] Handler registered on SMI# 0x%02x\\n", MERU_SMI_NUMBER));
    }}

    return Status;
}}
"#,
        smi_num = spec.smi_number,
    )
}

/// Template for the EDK2 .inf (build descriptor) file.
pub fn generate_inf_file(spec: &DxeDriverSpec) -> String {
    format!(
        r#"[Defines]
  INF_VERSION    = 0x00010017
  BASE_NAME      = {name}
  FILE_GUID      = {guid}
  MODULE_TYPE    = DXE_SMM_DRIVER
  VERSION_STRING = 1.0
  PI_SPECIFICATION_VERSION = 0x0001000A
  ENTRY_POINT    = MeruSmmDxeEntry

[Sources]
  MeruSmmDxe.c

[Packages]
  MdePkg/MdePkg.dec
  MdeModulePkg/MdeModulePkg.dec

[LibraryClasses]
  UefiDriverEntryPoint
  UefiBootServicesTableLib
  SmmServicesTableLib
  BaseMemoryLib
  DebugLib

[Protocols]
  gEfiSmmSwDispatch2ProtocolGuid

[Depex]
  gEfiSmmSwDispatch2ProtocolGuid
"#,
        name = spec.name,
        guid = spec.guid,
    )
}

/// Instructions for deploying the DXE driver on Dell Inspiron 7577.
pub fn deployment_instructions() -> &'static str {
    r#"
=== Ring -2 DXE Driver Deployment (Dell Inspiron 7577) ===

Prerequisites:
  - Secure Boot: DISABLED (confirmed via chipsec)
  - UEFI Shell access: F12 → UEFI Shell (or USB boot)
  - EFI System Partition: FAT32, accessible

Method 1: UEFI Shell Load
  1. Copy MeruSmmDxe.efi to USB drive (FAT32)
  2. Boot to UEFI Shell (F12 at Dell logo → UEFI Internal Shell)
  3. > fs0:                          (or appropriate filesystem)
  4. > load MeruSmmDxe.efi          (loads driver, registers SMI handler)
  5. > exit                          (continue boot to OS)
  Note: This is per-boot — driver must be reloaded each time.

Method 2: DriverOrder NVRAM (persistent)
  1. Copy MeruSmmDxe.efi to ESP:\EFI\Meru\MeruSmmDxe.efi
  2. From Linux (as root):
     efibootmgr -c -d /dev/sda -p 1 -l '\EFI\Meru\MeruSmmDxe.efi' \
       -L 'MeruSMM' --driver
  3. Reboot — firmware loads driver automatically at every boot

Method 3: BIOS-embedded (requires SPI flash — BLOCKED by BiosGuard)
  - Not feasible on this platform without hardware SPI programmer
  - BiosGuard (PFAT) prevents ring-0 writes to SPI flash
  - Would require desoldering SPI chip or exploiting BiosGuard itself

Ring-0 Communication:
  After OS boot, the MeruKmon driver triggers our handler:
    OUT 0xB2, 0xBD   (port 0xB2, value = MERU_SMI_NUMBER)
  The communication buffer must be set up in physically-contiguous
  memory (use MmAllocateContiguousMemory on Windows or
  dma_alloc_coherent on Linux) before triggering the SMI.
"#
}
