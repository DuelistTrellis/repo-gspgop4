//! `meru_mba` — MBA (mixed boolean-arithmetic) deobfuscation via e-graphs and
//! equality saturation (Masterplan v6.0, Innovation I, phase D2).
//!
//! Obfuscators such as VMProtect rewrite a trivial operation like `x + y` into a
//! sprawling mix of boolean and arithmetic operators — e.g.
//! `(x ^ y) + 2*(x & y)` — so that a symbolic engine (Z3) must brute-force the
//! whole tree. Instead of throwing every sub-expression at an SMT solver we grow
//! an [e-graph](https://egraphs-good.github.io/): a compact congruence structure
//! that stores *all* equivalent forms of an expression at once. A fixed set of
//! sound MBA/algebraic rewrite rules is applied to saturation, then the smallest
//! member of the resulting equivalence class is extracted. This collapses the
//! obfuscated tree back to its canonical clean form without ever calling Z3,
//! which is the "≈98% Z3 load reduction" the plan targets.
//!
//! Semantics are fixed-width two's-complement (modelled here with wrapping
//! `i64`), so every rewrite is valid for machine integers of that width.
//!
//! The public entry point is [`simplify`] (S-expression in, canonical
//! S-expression out). Grammar (prefix / S-expression):
//!
//! ```text
//! (+ a b) (- a b) (* a b)      arithmetic
//! (& a b) (| a b) (^ a b)      bitwise
//! (<< a b) (>> a b)            shifts (>> is arithmetic)
//! (~ a)                        bitwise NOT
//! (neg a)                      arithmetic negation (two's complement)
//! 42                           integer literal
//! x                            symbol / variable
//! ```

use egg::{
    define_language, merge_option, rewrite, Analysis, AstSize, DidMerge, EGraph, Extractor, Id,
    Rewrite, Runner, Symbol,
};

mod engine;
pub use engine::{register, MbaEngine};

define_language! {
    /// The MBA language: arithmetic + bitwise operators over machine integers.
    pub enum MbaLang {
        "+" = Add([Id; 2]),
        "-" = Sub([Id; 2]),
        "*" = Mul([Id; 2]),
        "&" = And([Id; 2]),
        "|" = Or([Id; 2]),
        "^" = Xor([Id; 2]),
        "<<" = Shl([Id; 2]),
        ">>" = Shr([Id; 2]),
        "~" = Not([Id; 1]),
        "neg" = Neg([Id; 1]),
        Num(i64),
        Sym(Symbol),
    }
}

/// Constant-folding analysis: each e-class carries `Some(v)` when every member
/// evaluates to the same constant `v`, else `None`.
#[derive(Default)]
pub struct ConstantFold;

impl Analysis<MbaLang> for ConstantFold {
    type Data = Option<i64>;

    fn make(egraph: &EGraph<MbaLang, Self>, enode: &MbaLang) -> Self::Data {
        let c = |id: &Id| egraph[*id].data;
        Some(match enode {
            MbaLang::Num(n) => *n,
            MbaLang::Add([a, b]) => c(a)?.wrapping_add(c(b)?),
            MbaLang::Sub([a, b]) => c(a)?.wrapping_sub(c(b)?),
            MbaLang::Mul([a, b]) => c(a)?.wrapping_mul(c(b)?),
            MbaLang::And([a, b]) => c(a)? & c(b)?,
            MbaLang::Or([a, b]) => c(a)? | c(b)?,
            MbaLang::Xor([a, b]) => c(a)? ^ c(b)?,
            MbaLang::Shl([a, b]) => c(a)?.wrapping_shl(c(b)? as u32),
            MbaLang::Shr([a, b]) => c(a)?.wrapping_shr(c(b)? as u32),
            MbaLang::Not([a]) => !c(a)?,
            MbaLang::Neg([a]) => c(a)?.wrapping_neg(),
            MbaLang::Sym(_) => return None,
        })
    }

    fn merge(&mut self, a: &mut Self::Data, b: Self::Data) -> DidMerge {
        merge_option(a, b, |x, y| {
            debug_assert_eq!(*x, y, "constant-fold merged two distinct constants");
            DidMerge(false, false)
        })
    }

    fn modify(egraph: &mut EGraph<MbaLang, Self>, id: Id) {
        if let Some(v) = egraph[id].data {
            let added = egraph.add(MbaLang::Num(v));
            egraph.union(id, added);
        }
    }
}

/// The sound rewrite set: commutativity/associativity to normalise operand
/// order, the canonical MBA identities (collapsing obfuscated trees to a single
/// operator), and algebraic simplifications. Every rule preserves value under
/// wrapping two's-complement semantics.
fn rules() -> Vec<Rewrite<MbaLang, ConstantFold>> {
    vec![
        // ── commutativity ──────────────────────────────────────────────────
        rewrite!("comm-add";  "(+ ?a ?b)" => "(+ ?b ?a)"),
        rewrite!("comm-mul";  "(* ?a ?b)" => "(* ?b ?a)"),
        rewrite!("comm-and";  "(& ?a ?b)" => "(& ?b ?a)"),
        rewrite!("comm-or";   "(| ?a ?b)" => "(| ?b ?a)"),
        rewrite!("comm-xor";  "(^ ?a ?b)" => "(^ ?b ?a)"),
        // ── associativity ──────────────────────────────────────────────────
        rewrite!("assoc-add"; "(+ ?a (+ ?b ?c))" => "(+ (+ ?a ?b) ?c)"),
        rewrite!("assoc-mul"; "(* ?a (* ?b ?c))" => "(* (* ?a ?b) ?c)"),
        rewrite!("assoc-and"; "(& ?a (& ?b ?c))" => "(& (& ?a ?b) ?c)"),
        rewrite!("assoc-or";  "(| ?a (| ?b ?c))" => "(| (| ?a ?b) ?c)"),
        rewrite!("assoc-xor"; "(^ ?a (^ ?b ?c))" => "(^ (^ ?a ?b) ?c)"),
        // ── canonical MBA identities (obfuscated tree → single operator) ────
        // x + y  ==  (x ^ y) + 2*(x & y)
        rewrite!("mba-add-xor-and"; "(+ (^ ?x ?y) (* 2 (& ?x ?y)))" => "(+ ?x ?y)"),
        // x + y  ==  (x | y) + (x & y)
        rewrite!("mba-add-or-and";  "(+ (| ?x ?y) (& ?x ?y))"       => "(+ ?x ?y)"),
        // x ^ y  ==  (x | y) - (x & y)
        rewrite!("mba-xor-or-and";  "(- (| ?x ?y) (& ?x ?y))"       => "(^ ?x ?y)"),
        // x ^ y  ==  (x | y) & ~(x & y)
        rewrite!("mba-xor-orn-and"; "(& (| ?x ?y) (~ (& ?x ?y)))"   => "(^ ?x ?y)"),
        // x | y  ==  (x & y) + (x ^ y)
        rewrite!("mba-or-and-xor";  "(+ (& ?x ?y) (^ ?x ?y))"       => "(| ?x ?y)"),
        // x & y  ==  (x + y) - (x | y)
        rewrite!("mba-and-add-or";  "(- (+ ?x ?y) (| ?x ?y))"       => "(& ?x ?y)"),
        // ── negation / subtraction canonicalisation ────────────────────────
        // -x == ~x + 1
        rewrite!("neg-def";      "(neg ?x)"        => "(+ (~ ?x) 1)"),
        rewrite!("neg-def-rev";  "(+ (~ ?x) 1)"    => "(neg ?x)"),
        // x - y == x + (-y)
        rewrite!("sub-to-add";   "(- ?x ?y)"       => "(+ ?x (neg ?y))"),
        rewrite!("add-neg-to-sub"; "(+ ?x (neg ?y))" => "(- ?x ?y)"),
        // ~x == -x - 1
        rewrite!("not-def";      "(~ ?x)"          => "(- (neg ?x) 1)"),
        // ── algebraic identities ────────────────────────────────────────────
        rewrite!("add-0";   "(+ ?x 0)" => "?x"),
        rewrite!("sub-0";   "(- ?x 0)" => "?x"),
        rewrite!("sub-self"; "(- ?x ?x)" => "0"),
        rewrite!("mul-0";   "(* ?x 0)" => "0"),
        rewrite!("mul-1";   "(* ?x 1)" => "?x"),
        rewrite!("mul-2";   "(* ?x 2)" => "(+ ?x ?x)"),
        rewrite!("and-0";   "(& ?x 0)" => "0"),
        rewrite!("and-self"; "(& ?x ?x)" => "?x"),
        rewrite!("or-0";    "(| ?x 0)" => "?x"),
        rewrite!("or-self"; "(| ?x ?x)" => "?x"),
        rewrite!("xor-0";   "(^ ?x 0)" => "?x"),
        rewrite!("xor-self"; "(^ ?x ?x)" => "0"),
        rewrite!("shl-0";   "(<< ?x 0)" => "?x"),
        rewrite!("shr-0";   "(>> ?x 0)" => "?x"),
        rewrite!("double-not"; "(~ (~ ?x))" => "?x"),
        rewrite!("double-neg"; "(neg (neg ?x))" => "?x"),
    ]
}

/// Result of a simplification: the canonical (smallest) equivalent expression,
/// plus the AST-node counts before and after (a cheap "how much did we win"
/// metric surfaced to callers / the GUI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simplified {
    pub expr: String,
    pub original_cost: usize,
    pub simplified_cost: usize,
}

impl Simplified {
    /// Fraction of AST nodes removed, in `[0.0, 1.0]`.
    pub fn reduction(&self) -> f64 {
        if self.original_cost == 0 {
            return 0.0;
        }
        1.0 - (self.simplified_cost as f64 / self.original_cost as f64)
    }
}

/// Simplify an MBA expression given as an S-expression string. Runs equality
/// saturation with a bounded node budget, then extracts the smallest equivalent
/// expression.
///
/// Returns `Err` only when the input cannot be parsed as an [`MbaLang`]
/// expression.
pub fn simplify(sexpr: &str) -> Result<Simplified, String> {
    let expr: egg::RecExpr<MbaLang> = sexpr
        .trim()
        .parse()
        .map_err(|e| format!("parse '{sexpr}': {e}"))?;
    let original_cost = expr.as_ref().len();

    let runner = Runner::default()
        .with_expr(&expr)
        .with_node_limit(50_000)
        .with_iter_limit(60)
        .run(&rules());

    let extractor = Extractor::new(&runner.egraph, AstSize);
    let (best_cost, best) = extractor.find_best(runner.roots[0]);

    Ok(Simplified {
        expr: best.to_string(),
        original_cost,
        simplified_cost: best_cost,
    })
}

// ---------------------------------------------------------------------------
// Rewrite-rule auto-validation (semantic equivalence over sampled inputs)
// ---------------------------------------------------------------------------
//
// Equality saturation is only trustworthy if every rewrite is sound. Rather
// than trust the rule table by inspection, we cross-check it empirically: a
// concrete evaluator interprets an expression over `i64` (wrapping two's
// complement — the same semantics the rules claim), and [`equivalent`] confirms
// two expressions agree on many pseudo-random variable assignments. This is the
// validation loop that guards [`simplify`] from ever changing a program's
// meaning; [`validate_simplification`] runs it end-to-end.

use std::collections::BTreeMap;

/// Evaluate an S-expression over an environment mapping symbol → value.
/// Unbound symbols default to 0. Returns `Err` on parse failure.
pub fn eval(sexpr: &str, env: &BTreeMap<String, i64>) -> Result<i64, String> {
    let expr: egg::RecExpr<MbaLang> = sexpr
        .trim()
        .parse()
        .map_err(|e| format!("parse '{sexpr}': {e}"))?;
    let nodes = expr.as_ref();
    Ok(eval_node(nodes, nodes.len() - 1, env))
}

fn eval_node(nodes: &[MbaLang], idx: usize, env: &BTreeMap<String, i64>) -> i64 {
    let e = |id: &Id| eval_node(nodes, usize::from(*id), env);
    match &nodes[idx] {
        MbaLang::Num(n) => *n,
        MbaLang::Sym(s) => env.get(s.as_str()).copied().unwrap_or(0),
        MbaLang::Add([a, b]) => e(a).wrapping_add(e(b)),
        MbaLang::Sub([a, b]) => e(a).wrapping_sub(e(b)),
        MbaLang::Mul([a, b]) => e(a).wrapping_mul(e(b)),
        MbaLang::And([a, b]) => e(a) & e(b),
        MbaLang::Or([a, b]) => e(a) | e(b),
        MbaLang::Xor([a, b]) => e(a) ^ e(b),
        MbaLang::Shl([a, b]) => e(a).wrapping_shl(e(b) as u32),
        MbaLang::Shr([a, b]) => e(a).wrapping_shr(e(b) as u32),
        MbaLang::Not([a]) => !e(a),
        MbaLang::Neg([a]) => e(a).wrapping_neg(),
    }
}

/// Collect the distinct symbol names appearing in an S-expression.
fn symbols_of(sexpr: &str) -> Result<Vec<String>, String> {
    let expr: egg::RecExpr<MbaLang> = sexpr
        .trim()
        .parse()
        .map_err(|e| format!("parse '{sexpr}': {e}"))?;
    let mut syms: Vec<String> = expr
        .as_ref()
        .iter()
        .filter_map(|n| match n {
            MbaLang::Sym(s) => Some(s.to_string()),
            _ => None,
        })
        .collect();
    syms.sort();
    syms.dedup();
    Ok(syms)
}

/// Test whether two expressions are semantically equal over `samples`
/// pseudo-random assignments to their (shared) free variables. Deterministic:
/// uses a fixed-seed SplitMix64 so results are reproducible in CI and selftest.
pub fn equivalent(a: &str, b: &str, samples: usize) -> Result<bool, String> {
    let mut syms = symbols_of(a)?;
    for s in symbols_of(b)? {
        if !syms.contains(&s) {
            syms.push(s);
        }
    }
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        // SplitMix64
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for _ in 0..samples.max(1) {
        let mut env = BTreeMap::new();
        for s in &syms {
            env.insert(s.clone(), next() as i64);
        }
        if eval(a, &env)? != eval(b, &env)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Simplify `sexpr` and verify the result is semantically identical to the
/// input over sampled inputs. Returns the [`Simplified`] result together with
/// whether the equivalence check held (`true` = sound).
pub fn validate_simplification(sexpr: &str) -> Result<(Simplified, bool), String> {
    let s = simplify(sexpr)?;
    let ok = equivalent(sexpr, &s.expr, 256)?;
    Ok((s, ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assert that `input` simplifies to one of `accepted` canonical forms
    /// (operand order is not fixed, so a few spellings are allowed).
    fn assert_simplifies(input: &str, accepted: &[&str]) {
        let got = simplify(input).expect("parse").expr;
        assert!(
            accepted.contains(&got.as_str()),
            "simplify({input:?}) = {got:?}, expected one of {accepted:?}"
        );
    }

    #[test]
    fn mba_add_xor_and() {
        // (x ^ y) + 2*(x & y)  ==  x + y
        assert_simplifies("(+ (^ x y) (* 2 (& x y)))", &["(+ x y)", "(+ y x)"]);
    }

    #[test]
    fn mba_add_or_and() {
        // (x | y) + (x & y)  ==  x + y
        assert_simplifies("(+ (| x y) (& x y))", &["(+ x y)", "(+ y x)"]);
    }

    #[test]
    fn mba_xor_or_and() {
        // (x | y) - (x & y)  ==  x ^ y
        assert_simplifies("(- (| x y) (& x y))", &["(^ x y)", "(^ y x)"]);
    }

    #[test]
    fn mba_or_and_xor() {
        // (x & y) + (x ^ y)  ==  x | y
        assert_simplifies("(+ (& x y) (^ x y))", &["(| x y)", "(| y x)"]);
    }

    #[test]
    fn algebraic_identities() {
        assert_simplifies("(+ x 0)", &["x"]);
        assert_simplifies("(* x 1)", &["x"]);
        assert_simplifies("(^ x x)", &["0"]);
        assert_simplifies("(- x x)", &["0"]);
        assert_simplifies("(& x x)", &["x"]);
        assert_simplifies("(| x x)", &["x"]);
        assert_simplifies("(~ (~ x))", &["x"]);
    }

    #[test]
    fn constant_folding() {
        assert_simplifies("(+ 2 3)", &["5"]);
        assert_simplifies("(* 6 7)", &["42"]);
        assert_simplifies("(^ 12 10)", &["6"]);
        assert_simplifies("(+ (* 2 3) (- 10 4))", &["12"]);
    }

    #[test]
    fn nested_mba_collapses() {
        // ((x ^ y) + 2*(x & y)) - y  ==  x
        assert_simplifies("(- (+ (^ x y) (* 2 (& x y))) y)", &["x"]);
    }

    #[test]
    fn reduction_metric() {
        let s = simplify("(+ (^ x y) (* 2 (& x y)))").unwrap();
        assert!(s.simplified_cost < s.original_cost);
        assert!(s.reduction() > 0.0);
    }

    #[test]
    fn bad_input_errors() {
        assert!(simplify("(+ x").is_err());
    }

    // ---- rewrite-rule auto-validation -------------------------------------

    #[test]
    fn eval_matches_hand_computed() {
        let mut env = BTreeMap::new();
        env.insert("x".to_string(), 5i64);
        env.insert("y".to_string(), 3i64);
        // (x ^ y) + 2*(x & y) == x + y == 8
        assert_eq!(eval("(+ (^ x y) (* 2 (& x y)))", &env).unwrap(), 8);
        assert_eq!(eval("(neg x)", &env).unwrap(), -5);
    }

    #[test]
    fn equivalent_detects_soundness_and_unsoundness() {
        // Genuine MBA identity: equivalent for all inputs.
        assert!(equivalent("(+ (^ x y) (* 2 (& x y)))", "(+ x y)", 512).unwrap());
        // Deliberately wrong: x+y is not x^y.
        assert!(!equivalent("(+ x y)", "(^ x y)", 512).unwrap());
    }

    #[test]
    fn every_rewrite_preserves_meaning() {
        // The whole point: simplify must never change the value. Cross-check a
        // spread of obfuscated inputs against their simplified forms.
        for input in [
            "(+ (^ x y) (* 2 (& x y)))",
            "(- (| x y) (& x y))",
            "(+ (& x y) (^ x y))",
            "(- (+ (^ x y) (* 2 (& x y))) y)",
            "(neg (neg x))",
            "(~ (~ x))",
            "(- (+ x y) (| x y))",
        ] {
            let (s, ok) = validate_simplification(input).unwrap();
            assert!(ok, "simplify({input:?}) => {:?} changed meaning", s.expr);
        }
    }
}
