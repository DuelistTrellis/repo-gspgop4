//! Intel Management Engine (ME) firmware analysis for Inspiron 7577.
//!
//! ME version: 11.8.92.4222 (Non-vPro)
//! This means ring -3 (ME code execution) is NOT available through standard
//! AMT/vPro interfaces. However, the ME firmware structure is documented here
//! for completeness.

use serde::{Deserialize, Serialize};

/// Intel ME firmware analysis results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeAnalysis {
    /// ME firmware version.
    pub version: String,
    /// ME firmware size in bytes.
    pub size: usize,
    /// Whether AMT/vPro is available (enables ring -3 OOB access).
    pub amt_available: bool,
    /// ME partitions found.
    pub partitions: Vec<MePartition>,
    /// Ring -3 feasibility assessment.
    pub ring_minus3_feasibility: String,
}

/// An ME firmware partition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MePartition {
    /// 4-char partition name (e.g., "FTPR", "MFS").
    pub name: String,
    /// Offset within ME firmware image.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
    /// Description of partition purpose.
    pub description: String,
}

/// Build ME analysis for the Inspiron 7577.
pub fn inspiron_7577_me_analysis() -> MeAnalysis {
    MeAnalysis {
        version: "11.8.92.4222".into(),
        size: 2_031_616,
        amt_available: false,  // HM175 chipset, Non-vPro firmware
        partitions: vec![
            MePartition {
                name: "FTPR".into(),
                offset: 0x1000,
                size: 0xA7000,
                description: "Factory Partition (668KB) — core ME kernel code, always present".into(),
            },
            MePartition {
                name: "MFS".into(),
                offset: 0xA8000,
                size: 0x64000,
                description: "ME File System (400KB) — configuration, logs, state storage".into(),
            },
            MePartition {
                name: "IVBP".into(),
                offset: 0x10C000,
                size: 0x4000,
                description: "Intel Virtual Boot Partition (16KB) — measured boot data".into(),
            },
            MePartition {
                name: "NFTP".into(),
                offset: 0x110000,
                size: 0xAC000,
                description: "Non-Factory Partition (688KB) — updatable ME code".into(),
            },
            MePartition {
                name: "FTUP".into(),
                offset: 0x110000,
                size: 0xAC000,
                description: "Factory Update Partition (688KB) — update staging area".into(),
            },
            MePartition {
                name: "FLOG".into(),
                offset: 0x1BC000,
                size: 0x1000,
                description: "Flash Log (4KB) — ME firmware update log".into(),
            },
            MePartition {
                name: "UTOK".into(),
                offset: 0x1BD000,
                size: 0x2000,
                description: "Update Token (8KB) — anti-rollback / version control".into(),
            },
            MePartition {
                name: "ISHC".into(),
                offset: 0x1BF000,
                size: 0x31000,
                description: "Integrated Sensor Hub Code (196KB) — ISH firmware".into(),
            },
        ],
        ring_minus3_feasibility: "\
            Ring -3 (ME code execution) is NOT feasible on this platform:\n\
            - HM175 chipset does NOT support AMT/vPro\n\
            - ME firmware is RSA-signed by Intel (cannot load custom code)\n\
            - INTEL-SA-00086 (CVE-2017-5705) was patched in ME 11.8.50+\n\
            - Current version 11.8.92 is post-patch\n\
            - No JTAG/DCI access confirmed\n\
            \n\
            Only the HECI/MEI driver (/dev/mei0 on Linux) provides limited \
            read-only status queries. Full ring -3 access is not available."
            .into(),
    }
}
