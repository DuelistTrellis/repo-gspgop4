//! BIOS firmware analysis results for Dell Inspiron 7577.
//!
//! This module documents the firmware structure discovered by analyzing the
//! `Inspiron_7577.hdr` update file (Dell PFS format, 11.1 MB).

use serde::{Deserialize, Serialize};

/// Analysis results from the Dell Inspiron 7577 BIOS firmware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiosAnalysis {
    /// Firmware file format.
    pub format: FirmwareFormat,
    /// Total firmware image size in bytes.
    pub total_size: u64,
    /// Platform identification.
    pub platform: PlatformInfo,
    /// Firmware volume inventory.
    pub volumes: Vec<FirmwareVolume>,
    /// SMM-related findings.
    pub smm_findings: SmmFindings,
    /// Identified vulnerabilities and entry points.
    pub attack_surface: AttackSurface,
}

/// Firmware container format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FirmwareFormat {
    /// Dell Package File Structure (PFS.HDR. signature).
    DellPfs { version: u32 },
    /// Raw SPI flash dump (with Intel Flash Descriptor).
    RawFlash,
    /// Standalone UEFI capsule.
    UefiCapsule,
}

/// Platform identification derived from firmware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub vendor: String,
    pub model: String,
    pub cpu_family: String,
    pub pch: String,
    /// Whether Secure Boot is enabled in firmware defaults.
    pub secure_boot_default: bool,
    /// Whether Intel BIOS Guard (PFAT) is present.
    pub bios_guard: bool,
    /// Whether Intel Boot Guard is configured.
    pub boot_guard: bool,
}

/// A firmware volume found within the image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareVolume {
    /// Offset within the firmware image.
    pub offset: u64,
    /// Size of the volume.
    pub size: u64,
    /// Volume GUID (EFI_FIRMWARE_VOLUME_HEADER.FvFormat).
    pub guid: String,
    /// What this volume contains.
    pub content_type: VolumeContent,
}

/// Classification of firmware volume content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VolumeContent {
    /// Pre-EFI Initialization modules.
    Pei,
    /// DXE (Driver Execution Environment) modules.
    Dxe,
    /// SMM (System Management Mode) modules.
    Smm,
    /// Combined DXE+SMM volume.
    DxeSmm,
    /// NVRAM variable storage.
    Nvram,
    /// Microcode updates.
    Microcode,
    /// Unknown or compressed.
    Unknown,
}

/// SMM-specific findings from firmware analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmmFindings {
    /// Whether SMM_CORE was found in the firmware.
    pub smm_core_present: bool,
    /// Number of SMM-type FFS files found.
    pub smm_module_count: u32,
    /// Number of COMBINED_SMM_DXE files found.
    pub combined_smm_dxe_count: u32,
    /// Known SMI handler entry numbers (from SwSMI dispatch).
    pub known_smi_numbers: Vec<u8>,
    /// Whether the SMM SW Dispatch protocol GUID was found.
    pub sw_dispatch_present: bool,
    /// SMRAM base address (from PCI config or TSEG MSR).
    pub smram_base: Option<u64>,
    /// SMRAM size.
    pub smram_size: Option<u64>,
}

/// Attack surface analysis for ring -2 entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackSurface {
    /// Viable entry paths for ring -2 code execution.
    pub entry_paths: Vec<EntryPath>,
    /// Protection mechanisms that must be bypassed or worked with.
    pub protections: Vec<Protection>,
    /// Recommended approach for this specific platform.
    pub recommended_approach: String,
}

/// A potential path to ring -2 code execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryPath {
    pub name: String,
    pub description: String,
    pub feasibility: Feasibility,
    pub requires_reflash: bool,
}

/// Feasibility assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Feasibility {
    /// Confirmed viable on this platform.
    Viable,
    /// Theoretically possible but untested.
    Theoretical,
    /// Blocked by hardware protections.
    Blocked,
}

/// A protection mechanism present in the firmware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Protection {
    pub name: String,
    pub status: ProtectionStatus,
    pub bypass_notes: Option<String>,
}

/// Status of a protection mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionStatus {
    Enabled,
    Disabled,
    Partial,
    Unknown,
}

/// Build the analysis results for the Dell Inspiron 7577 firmware.
///
/// Data sourced from:
/// - BIOS binary: `1+Insprion_7577_Vostro_7570_1.17.0--1+System+BIOS+with+BIOS+Guard+v1.17.0.bin` (8.7 MB)
/// - ME firmware: `Intel Management Engine (Non-VPro) Update v11.8.92.4222.bin` (1.9 MB, 11 partitions)
/// - EC firmware: `Embedded Controller v1.0.5.bin`
/// - PCR0 manifest: SHA256 hash of DXE volume for measured boot
/// - Model info: Inspiron 7577, Vostro 7570 (model IDs: 07FA, 07FB, 0802, 0803)
///
/// Key findings from recursive firmware parse (uefi_firmware + LZMA decompression):
/// - 748 total FFS files across 8 firmware volumes
/// - 279 DXE drivers, 139 SMM modules, 1 SMM_CORE, 74 PEIMs
/// - ME 11.8 (Non-vPro): FTPR, MFS, NFTP, ISHC partitions (no AMT/vPro ring -3 access)
pub fn inspiron_7577_analysis() -> BiosAnalysis {
    BiosAnalysis {
        format: FirmwareFormat::DellPfs { version: 1 },
        total_size: 9_109_504,  // Actual BIOS binary size (without PFS container)
        platform: PlatformInfo {
            vendor: "Dell".into(),
            model: "Inspiron 7577".into(),
            cpu_family: "Kaby Lake (i7-7700HQ, CPUID 906E9)".into(),
            pch: "HM175 (Sunrise Point-H)".into(),
            secure_boot_default: false,
            bios_guard: true,
            boot_guard: false, // Not verified, likely profile 0
        },
        volumes: vec![
            FirmwareVolume {
                offset: 0x000000,
                size: 0x60000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Pei,  // FV#0: PEI core + PEIMs (384KB)
            },
            FirmwareVolume {
                offset: 0x060000,
                size: 0x60000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Pei,  // FV#1: Additional PEIMs (384KB)
            },
            FirmwareVolume {
                offset: 0x0C0000,
                size: 0x11000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Pei,  // FV#2: Small PEI volume (68KB)
            },
            FirmwareVolume {
                offset: 0x0D1000,
                size: 0x40000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Microcode,  // FV#3: Microcode (256KB)
            },
            FirmwareVolume {
                offset: 0x111000,
                size: 0x10000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Nvram,  // FV#4: NVRAM (64KB)
            },
            FirmwareVolume {
                offset: 0x121000,
                size: 0x54F000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::DxeSmm,  // FV#5: Main DXE+SMM (5.4MB, LZMA compressed)
                // Contains 279 DXE drivers + 139 SMM modules + SMM_CORE (nested FV_IMAGE)
            },
            FirmwareVolume {
                offset: 0x670000,
                size: 0xD0000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Dxe,  // FV#6: Additional DXE (832KB)
            },
            FirmwareVolume {
                offset: 0x740000,
                size: 0x170000,
                guid: "8C8CE578-8A3D-4F1C-9935-896185C32DD3".into(),
                content_type: VolumeContent::Dxe,  // FV#7: Recovery DXE (1.4MB)
            },
        ],
        smm_findings: SmmFindings {
            smm_core_present: true,
            smm_module_count: 139,  // 139 SMM-type FFS files in compressed DXE volume
            combined_smm_dxe_count: 0,
            known_smi_numbers: vec![],  // Need runtime enumeration via SwSmiInputValue
            sw_dispatch_present: true,  // Present in decompressed firmware (depth=14)
            smram_base: None,  // Determine at runtime via IA32_SMRR_PHYSBASE MSR
            smram_size: None,  // Determine at runtime via IA32_SMRR_PHYSMASK MSR
        },
        attack_surface: AttackSurface {
            entry_paths: vec![
                EntryPath {
                    name: "DXE Driver from ESP".into(),
                    description: "Load custom DXE driver from EFI System Partition. \
                        Secure Boot is OFF, so unsigned PE32+ images are accepted. \
                        The driver registers an SMI handler via EFI_SMM_SW_DISPATCH2_PROTOCOL \
                        before ExitBootServices locks SMRAM.".into(),
                    feasibility: Feasibility::Viable,
                    requires_reflash: false,
                },
                EntryPath {
                    name: "UEFI Shell Application".into(),
                    description: "Run a UEFI Shell app that directly registers an SMI handler \
                        using SMM protocols. Requires UEFI Shell access (F12 boot menu on Dell).".into(),
                    feasibility: Feasibility::Viable,
                    requires_reflash: false,
                },
                EntryPath {
                    name: "SPI Flash Modification".into(),
                    description: "Inject DXE driver directly into the firmware SPI flash image. \
                        Blocked by Intel BIOS Guard (PFAT) which prevents ring-0 SPI writes.".into(),
                    feasibility: Feasibility::Blocked,
                    requires_reflash: true,
                },
                EntryPath {
                    name: "SMM Callout Exploit".into(),
                    description: "Exploit a vulnerability in existing SMM handlers (e.g., \
                        unvalidated CommBuffer pointer). Requires reverse-engineering compressed \
                        SMM modules and finding an input validation bug.".into(),
                    feasibility: Feasibility::Theoretical,
                    requires_reflash: false,
                },
            ],
            protections: vec![
                Protection {
                    name: "Intel BIOS Guard (PFAT)".into(),
                    status: ProtectionStatus::Enabled,
                    bypass_notes: Some("Prevents ring-0 SPI flash writes. Does NOT prevent \
                        loading DXE drivers from ESP when Secure Boot is off.".into()),
                },
                Protection {
                    name: "Secure Boot".into(),
                    status: ProtectionStatus::Disabled,
                    bypass_notes: Some("Disabled by user. Custom unsigned EFI binaries \
                        can be loaded from any boot device.".into()),
                },
                Protection {
                    name: "SMRAM Lock (D_LCK)".into(),
                    status: ProtectionStatus::Enabled,
                    bypass_notes: Some("Set by platform init before OS boot. Our DXE driver \
                        must register its handler BEFORE this lock is set.".into()),
                },
                Protection {
                    name: "SMM_BWP (BIOS Write Protection)".into(),
                    status: ProtectionStatus::Unknown,
                    bypass_notes: Some("Likely enabled. Prevents BIOS region writes outside SMM. \
                        Not relevant for our ESP-based approach.".into()),
                },
                Protection {
                    name: "Intel Boot Guard".into(),
                    status: ProtectionStatus::Unknown,
                    bypass_notes: Some("If in Profile 0 (not enforced), no impact. \
                        Kaby Lake supports it but OEM may not have provisioned ACM.".into()),
                },
            ],
            recommended_approach: "DXE Driver from ESP (path #1): Build a UEFI DXE driver \
                that registers a custom Software SMI handler. Place on EFI System Partition \
                and add to DriverOrder NVRAM variable. On boot, firmware loads our driver, \
                which registers SMI handler #0xME (chosen unused number). After OS boot, \
                the ring-0 MeruKmon driver triggers our SMI via OUT 0xB2,0xME with a \
                communication buffer in physically-contiguous memory.".into(),
        },
    }
}
