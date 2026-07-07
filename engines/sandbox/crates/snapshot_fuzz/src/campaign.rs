//! Coverage-guided fuzzing campaign: the ring-3 "slow path" that owns the corpus,
//! the mutation schedule and crash triage. Each iteration it picks a parent from
//! the corpus, mutates it, hands the candidate to an [`IterationRunner`] (which,
//! in production, restores the guest snapshot and resumes it under the VMM), and
//! keeps the candidate only if it discovered new edge coverage.
//!
//! The runner is abstracted behind a trait so the whole scheduler is exercised on
//! the host with a deterministic mock — the VMM-backed runner is `cfg(windows)`.

use crate::mutator::{self, MAX_INPUT};
use crate::rng::Rng;

/// How one iteration ended (mirrors the ring -1 `fuzz::FuzzOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Normal,
    Crash,
    Timeout,
    Error,
}

/// Result of running one candidate input.
#[derive(Debug, Clone)]
pub struct IterationResult {
    pub outcome: Outcome,
    /// New edges the VMM reported for this input (0 = nothing interesting).
    pub new_edges: u32,
    /// A stable hash of the coverage/crash context, used to deduplicate crashes.
    pub context_hash: u64,
}

/// Executes a single candidate. Implemented by the VMM-backed driver in prod and
/// by a mock in tests.
pub trait IterationRunner {
    fn run(&mut self, input: &[u8]) -> IterationResult;
}

/// One kept input plus how valuable it was.
#[derive(Debug, Clone)]
pub struct CorpusEntry {
    pub data: Vec<u8>,
    pub new_edges: u32,
    /// Times chosen as a parent (favours less-exercised entries a little).
    pub picks: u64,
}

/// A recorded, de-duplicated crash.
#[derive(Debug, Clone)]
pub struct Crash {
    pub input: Vec<u8>,
    pub context_hash: u64,
    pub outcome: Outcome,
}

/// Rolling campaign statistics for reporting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CampaignStats {
    pub execs: u64,
    pub corpus_size: usize,
    pub crashes: usize,
    pub timeouts: u64,
    pub total_new_edges: u64,
}

/// The fuzzing campaign state machine.
pub struct Campaign {
    rng: Rng,
    corpus: Vec<CorpusEntry>,
    crashes: Vec<Crash>,
    crash_hashes: Vec<u64>,
    stats: CampaignStats,
}

impl Campaign {
    /// Create a campaign seeded with `seeds` (empty seeds are dropped; if none
    /// remain a single one-byte seed is synthesised so mutation has a parent).
    pub fn new(seed_rng: u64, seeds: Vec<Vec<u8>>) -> Self {
        let mut corpus: Vec<CorpusEntry> = seeds
            .into_iter()
            .filter(|s| !s.is_empty() && s.len() <= MAX_INPUT)
            .map(|data| CorpusEntry { data, new_edges: 0, picks: 0 })
            .collect();
        if corpus.is_empty() {
            corpus.push(CorpusEntry { data: vec![0u8], new_edges: 0, picks: 0 });
        }
        Campaign {
            rng: Rng::new(seed_rng),
            corpus,
            crashes: Vec::new(),
            crash_hashes: Vec::new(),
            stats: CampaignStats { corpus_size: 0, ..Default::default() },
        }
    }

    /// Produce the next candidate input by mutating (and sometimes splicing)
    /// corpus parents. Also bumps the chosen parent's pick counter.
    fn next_candidate(&mut self) -> Vec<u8> {
        let parent_idx = self.pick_parent();
        self.corpus[parent_idx].picks += 1;
        let parent = self.corpus[parent_idx].data.clone();

        // ~1-in-4 iterations splice with a second parent when we have variety.
        if self.corpus.len() > 1 && self.rng.one_in(4) {
            let other = self.pick_parent();
            let b = self.corpus[other].data.clone();
            let spliced = mutator::splice(&parent, &b, &mut self.rng);
            mutator::havoc(&spliced, &mut self.rng)
        } else {
            mutator::havoc(&parent, &mut self.rng)
        }
    }

    /// Weighted parent choice: prefer higher-coverage, less-picked entries. Falls
    /// back to uniform when weights are all equal.
    fn pick_parent(&mut self) -> usize {
        let n = self.corpus.len();
        if n == 1 {
            return 0;
        }
        // Score favours new_edges and penalises repeated picks (energy assignment).
        let mut best = 0usize;
        let mut best_score = i128::MIN;
        // Sample a few candidates and take the best — cheap power scheduling.
        let samples = 3.min(n);
        for _ in 0..samples {
            let i = self.rng.below(n);
            let e = &self.corpus[i];
            let score = (e.new_edges as i128) * 16 - (e.picks as i128);
            if score > best_score {
                best_score = score;
                best = i;
            }
        }
        best
    }

    /// Run exactly one iteration against `runner`, updating corpus/crashes/stats.
    /// Returns the candidate's result so a caller can log or stream it.
    pub fn step(&mut self, runner: &mut dyn IterationRunner) -> IterationResult {
        let candidate = self.next_candidate();
        let result = runner.run(&candidate);
        self.stats.execs += 1;

        match result.outcome {
            Outcome::Crash => self.record_crash(&candidate, &result),
            Outcome::Timeout => self.stats.timeouts += 1,
            Outcome::Normal | Outcome::Error => {}
        }

        // Coverage-guided acceptance: keep inputs that expand the edge frontier.
        if result.new_edges > 0 {
            self.stats.total_new_edges += result.new_edges as u64;
            self.corpus.push(CorpusEntry {
                data: candidate,
                new_edges: result.new_edges,
                picks: 0,
            });
        }
        self.stats.corpus_size = self.corpus.len();
        result
    }

    fn record_crash(&mut self, input: &[u8], result: &IterationResult) {
        if self.crash_hashes.contains(&result.context_hash) {
            return; // already have a representative for this crash bucket
        }
        self.crash_hashes.push(result.context_hash);
        self.crashes.push(Crash {
            input: input.to_vec(),
            context_hash: result.context_hash,
            outcome: result.outcome,
        });
        self.stats.crashes = self.crashes.len();
    }

    /// Run up to `budget` iterations (stops early only if the runner is exhausted;
    /// the mock/VMM runner decides that). Returns the final stats snapshot.
    pub fn run(&mut self, runner: &mut dyn IterationRunner, budget: u64) -> CampaignStats {
        for _ in 0..budget {
            self.step(runner);
        }
        self.stats.clone()
    }

    pub fn stats(&self) -> &CampaignStats {
        &self.stats
    }

    pub fn corpus(&self) -> &[CorpusEntry] {
        &self.corpus
    }

    pub fn crashes(&self) -> &[Crash] {
        &self.crashes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mock target: it "covers new edges" when the input contains the next byte
    /// of a secret prefix, and "crashes" once the whole secret is matched. This is
    /// the classic magic-bytes benchmark a coverage-guided fuzzer must solve.
    struct MagicTarget {
        secret: Vec<u8>,
        best_prefix: usize,
    }

    impl MagicTarget {
        fn new(secret: &[u8]) -> Self {
            MagicTarget { secret: secret.to_vec(), best_prefix: 0 }
        }
        fn matching_prefix(&self, input: &[u8]) -> usize {
            let mut n = 0;
            while n < self.secret.len() && n < input.len() && input[n] == self.secret[n] {
                n += 1;
            }
            n
        }
    }

    impl IterationRunner for MagicTarget {
        fn run(&mut self, input: &[u8]) -> IterationResult {
            let pfx = self.matching_prefix(input);
            let mut new_edges = 0;
            if pfx > self.best_prefix {
                new_edges = (pfx - self.best_prefix) as u32;
                self.best_prefix = pfx;
            }
            let outcome = if pfx == self.secret.len() {
                Outcome::Crash
            } else {
                Outcome::Normal
            };
            IterationResult { outcome, new_edges, context_hash: pfx as u64 }
        }
    }

    #[test]
    fn discovers_coverage_and_grows_corpus() {
        let mut target = MagicTarget::new(b"ABCD");
        let mut c = Campaign::new(1234, vec![b"A".to_vec()]);
        let stats = c.run(&mut target, 20_000);
        // Should have expanded the corpus beyond the single seed as it learned
        // prefixes of the secret.
        assert!(stats.corpus_size > 1, "corpus did not grow: {stats:?}");
        assert!(stats.total_new_edges >= 3);
    }

    #[test]
    fn finds_crash_on_magic_bytes() {
        let mut target = MagicTarget::new(b"\x01\x02");
        let mut c = Campaign::new(777, vec![vec![0u8, 0u8]]);
        c.run(&mut target, 50_000);
        assert!(!c.crashes().is_empty(), "did not reach the crashing input");
    }

    #[test]
    fn crashes_are_deduplicated() {
        struct AlwaysCrash;
        impl IterationRunner for AlwaysCrash {
            fn run(&mut self, _input: &[u8]) -> IterationResult {
                IterationResult { outcome: Outcome::Crash, new_edges: 0, context_hash: 42 }
            }
        }
        let mut c = Campaign::new(9, vec![b"seed".to_vec()]);
        c.run(&mut AlwaysCrash, 100);
        // Every iteration crashed with the same context hash → one bucket.
        assert_eq!(c.crashes().len(), 1);
        assert_eq!(c.stats().crashes, 1);
    }

    #[test]
    fn empty_seeds_are_handled() {
        let c = Campaign::new(1, vec![vec![], vec![]]);
        assert_eq!(c.corpus().len(), 1); // synthesised seed
    }

    #[test]
    fn timeouts_are_counted() {
        struct AlwaysHang;
        impl IterationRunner for AlwaysHang {
            fn run(&mut self, _input: &[u8]) -> IterationResult {
                IterationResult { outcome: Outcome::Timeout, new_edges: 0, context_hash: 0 }
            }
        }
        let mut c = Campaign::new(2, vec![b"x".to_vec()]);
        let stats = c.run(&mut AlwaysHang, 50);
        assert_eq!(stats.timeouts, 50);
        assert_eq!(stats.crashes, 0);
    }
}
