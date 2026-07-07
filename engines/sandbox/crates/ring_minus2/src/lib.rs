//! `ring_minus2` — System Management Mode (ring -2) interface for MeruDevTools.
//!
//! This crate provides:
//! 1. **BIOS analysis types** — structures describing firmware layout and SMM
//!    module inventory (derived from Inspiron 7577 firmware analysis).
//! 2. **SMI communication protocol** — the wire format for ring-0 ↔ ring -2
//!    communication via Software SMI (port 0xB2).
//! 3. **DXE driver stub definitions** — types and constants for the UEFI DXE
//!    driver that registers our SMI handler before SMRAM lockdown.
//!
//! # Architecture
//!
//! ```text
//!  Ring 3 (MeruDevTools GUI/CLI)
//!    │ IOCTL
//!    ▼
//!  Ring 0 (MeruKmon driver)
//!    │ OUT 0xB2, smi_num
//!    ▼
//!  Ring -2 (SMM handler in SMRAM)
//!    │ Direct memory access, invisible to ring -1/0/3
//!    ▼
//!  Physical memory, MSRs, I/O ports — unrestricted
//! ```
//!
//! # Security Model
//!
//! The SMI handler executes in SMRAM (System Management RAM), which is:
//! - Invisible to the OS and hypervisor after SMRAM lock
//! - Protected by hardware (D_LCK bit in SMRAMC register)
//! - Only accessible during SMM execution (triggered by SMI#)
//!
//! # Deployment
//!
//! On the target machine (Dell Inspiron 7577, Secure Boot OFF):
//! 1. Build the DXE driver (EFI PE32+ image) with EDK2 or uefi-rs
//! 2. Place it on the EFI System Partition or flash via SPI (if BiosGuard allows)
//! 3. The DXE driver runs during boot, registers our SMI handler
//! 4. After ExitBootServices, SMRAM is locked — our handler is persistent
//! 5. Ring-0 driver triggers SMI via `OUT 0xB2, <number>` → handler executes

pub mod bios_analysis;
pub mod smi_protocol;
pub mod dxe_interface;
pub mod smm_capabilities;
pub mod me_analysis;
pub mod exploit;
pub mod orchestrator;
