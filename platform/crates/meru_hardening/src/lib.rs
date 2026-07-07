//! `meru_hardening` — Phase 11: tests, hardening, and release-readiness checks.
//!
//! Three modules:
//! - [`antidetect`]: anti-VM-detection validation (D31 stealth cross-cutting).
//! - [`security`]: static security audit of the repository configuration.
//! - [`smoke`]: end-to-end smoke tests for engines, providers, and pipelines.

pub mod antidetect;
pub mod security;
pub mod smoke;

/// Run the full hardening suite and return a combined pass/fail summary.
pub fn run_all(repo_root: &std::path::Path) -> HardeningReport {
    let ad_checks = antidetect::run_all_checks();
    let sec_findings = security::audit(repo_root);

    let (ad_pass, ad_fail, ad_total) = antidetect::summary(&ad_checks);
    let (sec_pass, sec_fail, sec_total) = security::summary(&sec_findings);

    HardeningReport {
        antidetect_passed: ad_pass,
        antidetect_failed: ad_fail,
        antidetect_total: ad_total,
        security_passed: sec_pass,
        security_failed: sec_fail,
        security_total: sec_total,
        checks: ad_checks,
        findings: sec_findings,
    }
}

#[derive(Debug)]
pub struct HardeningReport {
    pub antidetect_passed: usize,
    pub antidetect_failed: usize,
    pub antidetect_total: usize,
    pub security_passed: usize,
    pub security_failed: usize,
    pub security_total: usize,
    pub checks: Vec<antidetect::Check>,
    pub findings: Vec<security::Finding>,
}

impl HardeningReport {
    pub fn all_passed(&self) -> bool {
        self.antidetect_failed == 0 && self.security_failed == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_report_runs() {
        let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let root = std::path::Path::new(&manifest)
            .parent().and_then(|p| p.parent()).and_then(|p| p.parent())
            .unwrap_or(std::path::Path::new("."));
        let report = run_all(root);
        assert!(report.antidetect_total >= 10);
        assert!(report.security_total >= 5);
    }
}
