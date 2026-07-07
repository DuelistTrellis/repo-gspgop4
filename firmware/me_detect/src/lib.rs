//! `meru_firmware` — ring -2 / ring -3 detection for MeruDevTools v2.0.
//!
//! **ring -2 (SMM)**: probes SMRAM lock, BootGuard, SPI flash protection.
//! On Windows reads MSRs via the ring-0 driver; on Linux uses `/dev/mem`
//! (requires root) or reports "probe unavailable" gracefully.
//!
//! **ring -3 (Intel ME / AMD PSP)**: reads ME firmware version and status
//! via HECI/MEI ioctl (Linux: `/dev/mei0`, Windows: `\\.\HeciDevice`),
//! checks for known CVEs, detects manufacturing mode.
//! AMD PSP: reads via `/dev/sev` or CPUID leaf 0x8000001F.
//!
//! This crate is purely **defensive/detection** — it never executes code
//! in SMM or ME/PSP, only reads status from ring 3 / ring 0.

pub mod heci;
pub mod psp;
pub mod smm;

use std::fmt;

/// Risk level from firmware inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RiskLevel::Unknown => write!(f, "unknown"),
            RiskLevel::Low => write!(f, "low"),
            RiskLevel::Medium => write!(f, "medium"),
            RiskLevel::High => write!(f, "high"),
            RiskLevel::Critical => write!(f, "critical"),
        }
    }
}

/// Known Intel ME CVEs we check against the detected version.
#[derive(Debug, Clone)]
pub struct KnownCve {
    pub id: &'static str,
    pub description: &'static str,
    pub affected_versions: &'static str,
}

pub const KNOWN_ME_CVES: &[KnownCve] = &[
    KnownCve {
        id: "INTEL-SA-00086",
        description: "Multiple buffer overflows in ME 11.0-11.20 (RCE)",
        affected_versions: "ME 11.0 - 11.20",
    },
    KnownCve {
        id: "INTEL-SA-00125",
        description: "ME 11.x/12.x logic bug allowing local privilege escalation",
        affected_versions: "ME 11.x, 12.0 - 12.0.35",
    },
    KnownCve {
        id: "INTEL-SA-00213",
        description: "CSME/SPS/TXE multiple vulnerabilities",
        affected_versions: "CSME 11.x, 12.x; SPS; TXE 3.x/4.x",
    },
    KnownCve {
        id: "INTEL-SA-00289",
        description: "CSME 12.x-14.x subsystem vulnerabilities",
        affected_versions: "CSME 12.0 - 14.0.33",
    },
    KnownCve {
        id: "INTEL-SA-00391",
        description: "CSME insufficient access control",
        affected_versions: "CSME < 14.1.53, < 14.5.32, < 15.0.22",
    },
];

/// Full firmware security report.
#[derive(Debug, Clone)]
pub struct FirmwareReport {
    // ring -2: SMM
    pub smram_locked: Option<bool>,
    pub bootguard_enabled: Option<bool>,
    pub bootguard_verified: Option<bool>,
    pub spi_write_protected: Option<bool>,
    pub bios_lock_enabled: Option<bool>,

    // ring -3: Intel ME
    pub me_version: Option<String>,
    pub me_mode: Option<String>,
    pub me_manufacturing_mode: Option<bool>,
    pub me_hap_disabled: Option<bool>,
    pub me_cves: Vec<String>,

    // ring -3: AMD PSP
    pub psp_version: Option<String>,
    pub psp_ftpm_enabled: Option<bool>,
    pub sev_capable: Option<bool>,
    pub sev_es_capable: Option<bool>,
    pub sev_snp_capable: Option<bool>,

    // Overall
    pub risk_level: RiskLevel,
    pub findings: Vec<String>,
}

impl FirmwareReport {
    pub fn new() -> Self {
        FirmwareReport {
            smram_locked: None,
            bootguard_enabled: None,
            bootguard_verified: None,
            spi_write_protected: None,
            bios_lock_enabled: None,
            me_version: None,
            me_mode: None,
            me_manufacturing_mode: None,
            me_hap_disabled: None,
            me_cves: Vec::new(),
            psp_version: None,
            psp_ftpm_enabled: None,
            sev_capable: None,
            sev_es_capable: None,
            sev_snp_capable: None,
            risk_level: RiskLevel::Unknown,
            findings: Vec::new(),
        }
    }

    fn compute_risk(&mut self) {
        let mut level = RiskLevel::Low;

        // Critical: SMRAM unlocked
        if self.smram_locked == Some(false) {
            level = RiskLevel::Critical;
            self.findings.push("SMRAM is NOT locked (D_LCK=0) — SMM rootkit possible".into());
        }

        // Critical: ME in manufacturing mode
        if self.me_manufacturing_mode == Some(true) {
            level = RiskLevel::Critical;
            self.findings.push("Intel ME in manufacturing mode — full ME access exposed".into());
        }

        // High: known CVEs
        if !self.me_cves.is_empty() {
            if level < RiskLevel::High {
                level = RiskLevel::High;
            }
            for cve in &self.me_cves {
                self.findings.push(format!("ME firmware vulnerable to {cve}"));
            }
        }

        // Medium: BootGuard not verified
        if self.bootguard_enabled == Some(true) && self.bootguard_verified == Some(false) {
            if level < RiskLevel::Medium {
                level = RiskLevel::Medium;
            }
            self.findings.push("BootGuard enabled but NOT verified — boot chain not trusted".into());
        }

        // Medium: SPI not write-protected
        if self.spi_write_protected == Some(false) {
            if level < RiskLevel::Medium {
                level = RiskLevel::Medium;
            }
            self.findings.push("SPI flash NOT write-protected — firmware modification possible".into());
        }

        // Medium: BIOS lock not enabled
        if self.bios_lock_enabled == Some(false) {
            if level < RiskLevel::Medium {
                level = RiskLevel::Medium;
            }
            self.findings.push("BIOS_CNTL.BLE not set — BIOS write possible from ring 0".into());
        }

        self.risk_level = level;
    }
}

impl Default for FirmwareReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Main entry point: detect all firmware-level threats.
///
/// This is called by the Rust orchestrator (`meru_hardening`) to produce
/// a full ring -2 / ring -3 security profile of the analysis machine.
pub fn detect_firmware_threats() -> FirmwareReport {
    let mut report = FirmwareReport::new();

    // ring -2: SMM probes
    smm::probe_smram(&mut report);
    smm::probe_bootguard(&mut report);
    smm::probe_spi_protection(&mut report);
    smm::probe_bios_lock(&mut report);

    // ring -3: Intel ME
    heci::probe_me(&mut report);
    heci::check_me_cves(&mut report);

    // ring -3: AMD PSP
    psp::probe_psp(&mut report);

    // Compute overall risk
    report.compute_risk();

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_returns_report() {
        let report = detect_firmware_threats();
        // On a dev box, most probes return None (no access to MSRs/HECI)
        assert!(matches!(
            report.risk_level,
            RiskLevel::Unknown | RiskLevel::Low
        ));
    }

    #[test]
    fn critical_smram_unlocked() {
        let mut report = FirmwareReport::new();
        report.smram_locked = Some(false);
        report.compute_risk();
        assert_eq!(report.risk_level, RiskLevel::Critical);
        assert!(!report.findings.is_empty());
    }

    #[test]
    fn critical_me_manufacturing_mode() {
        let mut report = FirmwareReport::new();
        report.me_manufacturing_mode = Some(true);
        report.compute_risk();
        assert_eq!(report.risk_level, RiskLevel::Critical);
    }

    #[test]
    fn high_me_cves() {
        let mut report = FirmwareReport::new();
        report.me_cves.push("INTEL-SA-00086".into());
        report.compute_risk();
        assert_eq!(report.risk_level, RiskLevel::High);
    }

    #[test]
    fn known_cves_list() {
        assert!(KNOWN_ME_CVES.len() >= 5);
    }
}
