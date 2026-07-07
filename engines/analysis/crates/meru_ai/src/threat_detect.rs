//! Ring −2 / Ring −3 threat *detection* (design doc §8).
//!
//! We cannot place our own code in SMM (ring −2) or the Intel ME / AMD PSP
//! (ring −3) — those are firmware / a separate coprocessor. What we *can* do is
//! detect evasion or implants that operate there, by observing side effects:
//!
//! - **SMM (ring −2):** an SMI transparently steals thousands of cycles. A
//!   sample that fingerprints the environment via back-to-back RDTSC deltas can
//!   detect a sandbox; symmetrically, *we* can detect abnormally large RDTSC
//!   deltas that indicate an SMI fired (SMM activity) during a code region.
//! - **ME/PSP (ring −3):** detected via platform indicators (HECI/MEI device
//!   presence, known implant signatures) — attestation, not code execution.
//!
//! This module provides the analysis primitives; the actual RDTSC samples come
//! from the ring −1 VMM (`hypervisor::tsc`) at runtime.

/// Severity of a detected privileged-layer anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatLevel {
    None,
    Suspicious,
    Detected,
}

/// Detector for ring −2 / −3 anomalies from side-channel observations.
pub struct RingThreatDetector {
    /// RDTSC delta (cycles) above which we suspect an SMI fired.
    smi_cycle_threshold: u64,
}

impl RingThreatDetector {
    pub fn new() -> Self {
        // A normal instruction retires in a few to a few hundred cycles; an SMI
        // round-trip typically costs many thousands. 10k is a conservative gate.
        RingThreatDetector { smi_cycle_threshold: 10_000 }
    }

    pub fn with_smi_threshold(mut self, cycles: u64) -> Self {
        self.smi_cycle_threshold = cycles;
        self
    }

    /// Analyse a sequence of consecutive RDTSC readings taken across a code
    /// region. Returns `Detected` if any inter-sample delta exceeds the SMI
    /// threshold (an SMI — ring −2 activity — most likely fired).
    pub fn analyze_rdtsc_series(&self, samples: &[u64]) -> (ThreatLevel, Vec<u64>) {
        let mut spikes = Vec::new();
        for w in samples.windows(2) {
            let delta = w[1].saturating_sub(w[0]);
            if delta >= self.smi_cycle_threshold {
                spikes.push(delta);
            }
        }
        let level = if spikes.is_empty() {
            ThreatLevel::None
        } else if spikes.len() == 1 {
            ThreatLevel::Suspicious
        } else {
            ThreatLevel::Detected
        };
        (level, spikes)
    }

    /// Assess ring −3 (ME/PSP) exposure from platform indicators.
    ///
    /// `mei_device_present`: the HECI/MEI interface is exposed (normal on Intel
    /// but relevant context). `known_implant_signature`: a scan matched a known
    /// ME implant. This is attestation-style detection, never code execution.
    pub fn assess_me_exposure(
        &self,
        mei_device_present: bool,
        known_implant_signature: bool,
    ) -> ThreatLevel {
        if known_implant_signature {
            ThreatLevel::Detected
        } else if mei_device_present {
            ThreatLevel::Suspicious
        } else {
            ThreatLevel::None
        }
    }
}

impl Default for RingThreatDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Where our own code can execute vs. where we can only *detect*. Drives the
/// GUI "Ring coverage" badge (design doc §8): `3✓ 0✓ −1✓ / −2 detect / −3
/// detect / 1,2 n/a`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingCoverage {
    /// Our code runs here (rings 3, 0, −1).
    Execute,
    /// We cannot run here but can detect activity (rings −2, −3).
    DetectOnly,
    /// Architecturally present but unused by any OS — nothing to analyse
    /// (rings 1, 2).
    NotApplicable,
}

/// A consolidated ring −2 / −3 threat report for the pipeline / GUI.
#[derive(Debug, Clone, PartialEq)]
pub struct RingThreatReport {
    /// SMM (ring −2) verdict from RDTSC side-channel analysis.
    pub smm_level: ThreatLevel,
    /// The oversized RDTSC deltas that triggered the SMM verdict.
    pub smi_spikes: Vec<u64>,
    /// ME/PSP (ring −3) verdict from platform attestation indicators.
    pub me_level: ThreatLevel,
}

impl RingThreatReport {
    /// The overall privileged-layer verdict is the worst of the two rings.
    pub fn overall(&self) -> ThreatLevel {
        [self.smm_level, self.me_level]
            .into_iter()
            .max_by_key(|l| match l {
                ThreatLevel::None => 0,
                ThreatLevel::Suspicious => 1,
                ThreatLevel::Detected => 2,
            })
            .unwrap_or(ThreatLevel::None)
    }
}

/// Static coverage map for a given ring number (positive = CPU rings, negative
/// = sub-OS layers). Honest about what the platform can and cannot do.
pub fn ring_coverage(ring: i8) -> RingCoverage {
    match ring {
        3 | 0 | -1 => RingCoverage::Execute,
        -2 | -3 => RingCoverage::DetectOnly,
        _ => RingCoverage::NotApplicable,
    }
}

impl RingThreatDetector {
    /// Run both ring −2 and ring −3 assessments and fold them into one report.
    pub fn assess(
        &self,
        rdtsc_samples: &[u64],
        mei_device_present: bool,
        known_implant_signature: bool,
    ) -> RingThreatReport {
        let (smm_level, smi_spikes) = self.analyze_rdtsc_series(rdtsc_samples);
        let me_level = self.assess_me_exposure(mei_device_present, known_implant_signature);
        RingThreatReport { smm_level, smi_spikes, me_level }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_smi_when_deltas_small() {
        let d = RingThreatDetector::new();
        let samples = [1000, 1100, 1250, 1300];
        let (level, spikes) = d.analyze_rdtsc_series(&samples);
        assert_eq!(level, ThreatLevel::None);
        assert!(spikes.is_empty());
    }

    #[test]
    fn single_smi_is_suspicious() {
        let d = RingThreatDetector::new();
        let samples = [1000, 1100, 50_000, 50_200];
        let (level, spikes) = d.analyze_rdtsc_series(&samples);
        assert_eq!(level, ThreatLevel::Suspicious);
        assert_eq!(spikes.len(), 1);
    }

    #[test]
    fn repeated_smi_is_detected() {
        let d = RingThreatDetector::new();
        let samples = [0, 40_000, 40_100, 90_000];
        let (level, _) = d.analyze_rdtsc_series(&samples);
        assert_eq!(level, ThreatLevel::Detected);
    }

    #[test]
    fn me_exposure_levels() {
        let d = RingThreatDetector::new();
        assert_eq!(d.assess_me_exposure(false, false), ThreatLevel::None);
        assert_eq!(d.assess_me_exposure(true, false), ThreatLevel::Suspicious);
        assert_eq!(d.assess_me_exposure(true, true), ThreatLevel::Detected);
    }

    #[test]
    fn coverage_map_is_honest() {
        assert_eq!(ring_coverage(3), RingCoverage::Execute);
        assert_eq!(ring_coverage(0), RingCoverage::Execute);
        assert_eq!(ring_coverage(-1), RingCoverage::Execute);
        assert_eq!(ring_coverage(-2), RingCoverage::DetectOnly);
        assert_eq!(ring_coverage(-3), RingCoverage::DetectOnly);
        assert_eq!(ring_coverage(1), RingCoverage::NotApplicable);
        assert_eq!(ring_coverage(2), RingCoverage::NotApplicable);
    }

    #[test]
    fn report_overall_is_worst_ring() {
        let d = RingThreatDetector::new();
        // SMM clean, ME implant found → overall Detected.
        let r = d.assess(&[1000, 1100], true, true);
        assert_eq!(r.smm_level, ThreatLevel::None);
        assert_eq!(r.me_level, ThreatLevel::Detected);
        assert_eq!(r.overall(), ThreatLevel::Detected);

        // Both clean → None.
        let clean = d.assess(&[1000, 1100], false, false);
        assert_eq!(clean.overall(), ThreatLevel::None);
    }
}
