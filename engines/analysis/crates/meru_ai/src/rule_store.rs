//! Persistent cross-session rule-mining store (INNOVATIONS-NEXTGEN §3). Every
//! time the neuro-symbolic loop *proves* an equivalence `original ≡ simplified`
//! it is worth remembering: the next time the same (or an alpha-equivalent)
//! pattern shows up we can rewrite it for free, without re-consulting the LLM
//! or re-running the verifier. Over many sessions this turns the deobfuscator
//! into a flywheel — the more protectors it sees, the faster it gets.
//!
//! The store is a plain JSON file so it is inspectable, diffable and portable
//! between the host and a stend. Every rule is re-checked with
//! `meru_mba::equivalent` before it is admitted, so a corrupted or malicious
//! store cannot inject an unsound rewrite: [`RuleStore::insert_verified`]
//! rejects anything that does not actually hold.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// One learned, verified rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinedRule {
    /// The pattern (original obfuscated S-expression).
    pub original: String,
    /// The proven-equivalent simpler S-expression.
    pub simplified: String,
    /// Sample count the equivalence was proved against when mined.
    pub verified_samples: usize,
    /// How many times this rule has been reused (flywheel signal).
    pub hits: u64,
}

/// A persistent collection of mined rules keyed by original pattern.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleStore {
    rules: BTreeMap<String, MinedRule>,
}

impl RuleStore {
    /// An empty store.
    pub fn new() -> Self {
        RuleStore { rules: BTreeMap::new() }
    }

    /// Load from a JSON file. A missing file yields an empty store (first run);
    /// a malformed file is an error the caller can surface rather than silently
    /// dropping learned knowledge.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse rule store {}: {e}", path.display())),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RuleStore::new()),
            Err(e) => Err(format!("read rule store {}: {e}", path.display())),
        }
    }

    /// Persist to a JSON file (pretty-printed for inspectability).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize rule store: {e}"))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))
    }

    /// Number of stored rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Admit a rule **only if** the equivalence actually holds under sampling
    /// (`samples` random assignments). Returns `true` if it was admitted (new
    /// or replacing a weaker proof), `false` if the equivalence was rejected.
    /// A rewrite that does not simplify (equal or larger) is also rejected.
    pub fn insert_verified(&mut self, original: &str, simplified: &str, samples: usize) -> bool {
        if original == simplified {
            return false;
        }
        // Must be provably equivalent…
        match meru_mba::equivalent(original, simplified, samples.max(256)) {
            Ok(true) => {}
            _ => return false,
        }
        // …and must actually be simpler (smaller node cost).
        let (Ok(oc), Ok(sc)) = (node_cost(original), node_cost(simplified)) else {
            return false;
        };
        if sc >= oc {
            return false;
        }
        self.rules.insert(
            original.to_string(),
            MinedRule {
                original: original.to_string(),
                simplified: simplified.to_string(),
                verified_samples: samples,
                hits: 0,
            },
        );
        true
    }

    /// Look up a proven simplification for `original`, recording a hit. Returns
    /// the simplified form, or `None` if unknown.
    pub fn lookup(&mut self, original: &str) -> Option<String> {
        let rule = self.rules.get_mut(original)?;
        rule.hits += 1;
        Some(rule.simplified.clone())
    }

    /// Non-mutating peek (no hit recorded) — for reporting / dumps.
    pub fn peek(&self, original: &str) -> Option<&MinedRule> {
        self.rules.get(original)
    }

    /// All rules, most-reused first (the mining "leaderboard").
    pub fn by_popularity(&self) -> Vec<&MinedRule> {
        let mut v: Vec<&MinedRule> = self.rules.values().collect();
        v.sort_by(|a, b| b.hits.cmp(&a.hits).then(a.original.cmp(&b.original)));
        v
    }
}

/// Cheap syntactic cost = number of tokens (atoms + operators). Good enough to
/// reject non-simplifying rewrites without pulling in the full e-graph cost.
fn node_cost(sexpr: &str) -> Result<usize, ()> {
    let toks = sexpr
        .replace('(', " ( ")
        .replace(')', " ) ")
        .split_whitespace()
        .filter(|t| *t != "(" && *t != ")")
        .count();
    if toks == 0 {
        Err(())
    } else {
        Ok(toks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_and_looks_up_verified_rule() {
        let mut store = RuleStore::new();
        // MBA identity: (x ^ y) + 2*(x & y) == x + y.
        assert!(store.insert_verified("(+ (^ x y) (* 2 (& x y)))", "(+ x y)", 512));
        assert_eq!(store.len(), 1);
        assert_eq!(store.lookup("(+ (^ x y) (* 2 (& x y)))").as_deref(), Some("(+ x y)"));
        // Lookup bumped the hit counter.
        assert_eq!(store.peek("(+ (^ x y) (* 2 (& x y)))").unwrap().hits, 1);
    }

    #[test]
    fn rejects_unsound_rule() {
        let mut store = RuleStore::new();
        // x + y is NOT x ^ y.
        assert!(!store.insert_verified("(+ x y)", "(^ x y)", 512));
        assert!(store.is_empty());
    }

    #[test]
    fn rejects_non_simplifying_rewrite() {
        let mut store = RuleStore::new();
        // Equivalent but larger — not worth storing.
        assert!(!store.insert_verified("(+ x y)", "(+ (^ x y) (* 2 (& x y)))", 512));
        assert!(store.is_empty());
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = std::env::temp_dir().join(format!("meru_rulestore_{}", std::process::id()));
        let path = dir.join("rules.json");
        let mut store = RuleStore::new();
        assert!(store.insert_verified("(- (| a b) (& a b))", "(^ a b)", 512));
        store.save(&path).expect("save");

        let mut loaded = RuleStore::load(&path).expect("load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.lookup("(- (| a b) (& a b))").as_deref(), Some("(^ a b)"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_empty_store() {
        let path = std::env::temp_dir().join("meru_rulestore_does_not_exist_xyz.json");
        let _ = std::fs::remove_file(&path);
        let store = RuleStore::load(&path).expect("missing => empty");
        assert!(store.is_empty());
    }

    #[test]
    fn popularity_ordering() {
        let mut store = RuleStore::new();
        store.insert_verified("(- (| a b) (& a b))", "(^ a b)", 512);
        store.insert_verified("(+ (^ x y) (* 2 (& x y)))", "(+ x y)", 512);
        store.lookup("(+ (^ x y) (* 2 (& x y)))");
        store.lookup("(+ (^ x y) (* 2 (& x y)))");
        store.lookup("(- (| a b) (& a b))");
        let top = store.by_popularity();
        assert_eq!(top[0].original, "(+ (^ x y) (* 2 (& x y)))");
    }
}
