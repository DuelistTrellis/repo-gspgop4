//! Deterministic response cache keyed by SHA-256 of the input.
//!
//! Identical inputs always produce the same cached hypothesis, avoiding
//! redundant LLM inference. The cache is in-memory (per-session); persistence
//! across sessions is a future enhancement.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::hypothesizer::Hypothesis;

/// Thread-safe in-memory cache mapping input-hash → hypothesis.
pub struct ResponseCache {
    entries: Mutex<HashMap<String, Hypothesis>>,
    hits: Mutex<u64>,
    misses: Mutex<u64>,
}

impl ResponseCache {
    pub fn new() -> Self {
        ResponseCache {
            entries: Mutex::new(HashMap::new()),
            hits: Mutex::new(0),
            misses: Mutex::new(0),
        }
    }

    /// Compute a hex-encoded SHA-256 key for `(role, input)`.
    fn key(role: &str, input: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(role.as_bytes());
        hasher.update(b"\x00");
        hasher.update(input.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Look up a cached hypothesis. Returns `None` on miss.
    pub fn get(&self, role: &str, input: &str) -> Option<Hypothesis> {
        let k = Self::key(role, input);
        let map = self.entries.lock().unwrap();
        if let Some(h) = map.get(&k) {
            *self.hits.lock().unwrap() += 1;
            let mut cached = h.clone();
            cached.cached = true;
            Some(cached)
        } else {
            *self.misses.lock().unwrap() += 1;
            None
        }
    }

    /// Store a hypothesis in the cache.
    pub fn put(&self, role: &str, input: &str, hypothesis: &Hypothesis) {
        let k = Self::key(role, input);
        self.entries.lock().unwrap().insert(k, hypothesis.clone());
    }

    pub fn hits(&self) -> u64 {
        *self.hits.lock().unwrap()
    }

    pub fn misses(&self) -> u64 {
        *self.misses.lock().unwrap()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_miss_then_hit() {
        let c = ResponseCache::new();
        assert!(c.get("mba", "(+ x y)").is_none());
        assert_eq!(c.misses(), 1);

        let h = Hypothesis { content: "x".into(), confidence: 1.0, cached: false };
        c.put("mba", "(+ x y)", &h);

        let got = c.get("mba", "(+ x y)").unwrap();
        assert_eq!(got.content, "x");
        assert!(got.cached);
        assert_eq!(c.hits(), 1);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn different_roles_are_separate_keys() {
        let c = ResponseCache::new();
        let h = Hypothesis { content: "a".into(), confidence: 0.9, cached: false };
        c.put("mba", "x", &h);
        assert!(c.get("handler", "x").is_none());
        assert!(c.get("mba", "x").is_some());
    }
}
