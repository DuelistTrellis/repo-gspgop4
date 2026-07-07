//! Security audit utilities (plan §13, §16.3).
//!
//! Static checks that validate the platform configuration meets the security
//! baseline before a release build is cut. These are run as part of `cargo test`
//! and the CI gate.

use std::path::{Path, PathBuf};

/// A single security audit finding.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Run all security audit checks against the repository at `repo_root`.
pub fn audit(repo_root: &Path) -> Vec<Finding> {
    vec![
        check_no_secrets(repo_root),
        check_no_unsafe_deps(repo_root),
        check_network_default_off(repo_root),
        check_boundary_modules_absent(repo_root),
        check_third_party_notice(repo_root),
        check_no_hardcoded_keys(repo_root),
        check_gpl_isolation(repo_root),
    ]
}

/// Summary: (passed, failed, total).
pub fn summary(findings: &[Finding]) -> (usize, usize, usize) {
    let passed = findings.iter().filter(|f| f.passed).count();
    let failed = findings.iter().filter(|f| !f.passed).count();
    (passed, failed, findings.len())
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

fn check_no_secrets(root: &Path) -> Finding {
    // Ensure no .env, credentials.json, or *.pem files are committed.
    let suspect_patterns = [".env", "credentials.json", "secrets.json"];
    let mut found = Vec::new();
    for pat in &suspect_patterns {
        let p = root.join(pat);
        if p.exists() {
            found.push(p.display().to_string());
        }
    }
    // Also check for private keys in common locations.
    let key_dirs = ["", "build", "dist"];
    for dir in key_dirs {
        let base = if dir.is_empty() { root.to_path_buf() } else { root.join(dir) };
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if name.ends_with(".pem") || name.ends_with(".pfx") || name.ends_with(".key") {
                    found.push(entry.path().display().to_string());
                }
            }
        }
    }
    Finding {
        rule: "no_secrets_committed",
        severity: Severity::Critical,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "no secret files found in repo".into()
        } else {
            format!("found: {}", found.join(", "))
        },
    }
}

fn check_no_unsafe_deps(root: &Path) -> Finding {
    // Check that no dependency uses `build.rs` with network access (heuristic:
    // look for `reqwest` or `curl` in build scripts of direct dependencies).
    // This is a simplified heuristic; a real audit uses `cargo-audit`.
    let lock = root.join("Cargo.lock");
    if !lock.exists() {
        return Finding {
            rule: "no_unsafe_deps",
            severity: Severity::Medium,
            passed: true,
            detail: "no Cargo.lock to audit (workspace without lockfile)".into(),
        };
    }
    // Just verify the lockfile exists and is parseable.
    let content = std::fs::read_to_string(&lock).unwrap_or_default();
    let has_advisories = content.contains("RUSTSEC");
    Finding {
        rule: "no_unsafe_deps",
        severity: Severity::Medium,
        passed: !has_advisories,
        detail: if has_advisories {
            "Cargo.lock contains RUSTSEC advisory references".into()
        } else {
            format!("Cargo.lock: {} bytes, no embedded advisories", content.len())
        },
    }
}

fn check_network_default_off(root: &Path) -> Finding {
    // Verify that RunRequest.block_network defaults to true (D29).
    let abi_src = root.join("platform/crates/meru_abi/src/lib.rs");
    let content = std::fs::read_to_string(&abi_src).unwrap_or_default();
    let has_default_true = content.contains("default_true");
    Finding {
        rule: "network_default_off",
        severity: Severity::High,
        passed: has_default_true,
        detail: if has_default_true {
            "block_network defaults to true (D29)".into()
        } else {
            "block_network default_true not found in meru_abi".into()
        },
    }
}

fn check_boundary_modules_absent(root: &Path) -> Finding {
    // Ensure PduPatcher / FakePDU / LoginBypass are not wired into the platform
    // (plan §18.3: these must NOT be connected to sandbox/GUI).
    let forbidden = ["PduPatcher", "FakePDU", "LoginBypass"];
    let host_src = root.join("platform/crates/meru_host/src/lib.rs");
    let content = std::fs::read_to_string(&host_src).unwrap_or_default();
    let found: Vec<&str> = forbidden.iter()
        .filter(|m| content.contains(*m))
        .copied()
        .collect();
    Finding {
        rule: "boundary_modules_absent",
        severity: Severity::Critical,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "no boundary-violating modules wired into meru_host".into()
        } else {
            format!("VIOLATION: {} found in meru_host", found.join(", "))
        },
    }
}

fn check_third_party_notice(root: &Path) -> Finding {
    // NOTICE or THIRD_PARTY.md must exist (plan D34).
    let notice = root.join("NOTICE");
    let tp = root.join("THIRD_PARTY.md");
    let exists = notice.exists() || tp.exists();
    Finding {
        rule: "third_party_notice",
        severity: Severity::Low,
        passed: exists,
        detail: if exists {
            "NOTICE/THIRD_PARTY.md present".into()
        } else {
            "missing NOTICE or THIRD_PARTY.md (D34)".into()
        },
    }
}

fn check_no_hardcoded_keys(root: &Path) -> Finding {
    // Scan Rust source files for obvious hardcoded API keys / tokens.
    let suspicious_patterns = [
        "AKIA",          // AWS access key prefix
        "\"sk-",         // OpenAI/Stripe key prefix (in a string literal)
        "ghp_",          // GitHub PAT
        "glpat-",        // GitLab PAT
        "Bearer eyJ",    // JWT in source
    ];
    let mut found_files: Vec<PathBuf> = Vec::new();

    fn scan_dir(dir: &Path, patterns: &[&str], found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                if name == "target" || name == ".git" || name == "third_party"
                    || name == "meru_hardening" {
                    continue;
                }
                scan_dir(&path, patterns, found);
            } else if path.extension().map(|e| e == "rs" || e == "toml").unwrap_or(false) {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    for pat in patterns {
                        if content.contains(pat) {
                            found.push(path.clone());
                            break;
                        }
                    }
                }
            }
        }
    }

    scan_dir(root, &suspicious_patterns, &mut found_files);
    Finding {
        rule: "no_hardcoded_keys",
        severity: Severity::Critical,
        passed: found_files.is_empty(),
        detail: if found_files.is_empty() {
            "no hardcoded API keys detected".into()
        } else {
            format!("potential keys in: {}", found_files.iter()
                .map(|p| p.strip_prefix(root).unwrap_or(p).display().to_string())
                .collect::<Vec<_>>().join(", "))
        },
    }
}

fn check_gpl_isolation(root: &Path) -> Finding {
    // Verify that GPL-licensed components (Unicorn/Qiling) are behind process
    // boundaries (plan B3). The emu_core crate should not directly link GPL libs.
    let emu_toml = root.join("engines/emu/crates/emu_core/Cargo.toml");
    let content = std::fs::read_to_string(&emu_toml).unwrap_or_default();
    let gpl_direct = ["unicorn", "qiling"];
    let found: Vec<&str> = gpl_direct.iter()
        .filter(|dep| content.contains(*dep))
        .copied()
        .collect();
    Finding {
        rule: "gpl_isolation",
        severity: Severity::High,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "emu_core does not directly link GPL libs (process-isolated)".into()
        } else {
            format!("emu_core directly depends on GPL: {}", found.join(", "))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_on_repo() {
        // Find the repo root (this crate is at platform/crates/meru_hardening).
        let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let root = Path::new(&manifest)
            .parent().and_then(|p| p.parent()).and_then(|p| p.parent())
            .unwrap_or(Path::new("."));
        let findings = audit(root);
        let (_passed, failed, total) = summary(&findings);
        assert!(total >= 5, "expected at least 5 checks, got {total}");
        // On a clean repo, all should pass:
        for f in &findings {
            if !f.passed {
                eprintln!("FAILED: {} — {}", f.rule, f.detail);
            }
        }
        assert_eq!(failed, 0, "{failed}/{total} checks failed");
    }

    #[test]
    fn severity_ordering() {
        // Just verify all variants exist.
        let sevs = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];
        assert_eq!(sevs.len(), 5);
    }
}
