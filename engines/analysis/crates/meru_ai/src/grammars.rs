//! GBNF grammars for constraining LLM output to strictly parseable formats.
//!
//! llama.cpp supports grammar-constrained generation via GBNF (a BNF-like
//! notation). Using a grammar eliminates free-form "chat" output and ensures
//! the response is always machine-parseable, dramatically reducing parse errors
//! and hallucination noise.

/// GBNF grammar for MBA S-expressions.
///
/// Forces the LLM to output *only* a valid S-expression over the MBA language:
/// `(+ a b)`, `(^ x y)`, `42`, `x`, etc. No prose, no explanation — just the
/// canonical simplified form.
pub const GRAMMAR_MBA_SEXPR: &str = r#"
root   ::= ws expr ws
expr   ::= atom | sexp
atom   ::= number | symbol
number ::= "-"? [0-9]+
symbol ::= [a-zA-Z_] [a-zA-Z0-9_]*
sexp   ::= "(" ws op ws expr ws expr ws ")"
         | "(" ws unop ws expr ws ")"
op     ::= "+" | "-" | "*" | "&" | "|" | "^" | "<<" | ">>"
unop   ::= "~" | "neg"
ws     ::= [ \t\n]*
"#;

/// GBNF grammar for handler classification JSON.
///
/// Forces the LLM to output exactly one JSON object with `op` (the semantic
/// opcode tag) and `confidence` (a float 0–1). No extra fields, no prose.
pub const GRAMMAR_HANDLER_JSON: &str = r#"
root       ::= ws "{" ws "\"op\"" ws ":" ws "\"" opname "\"" ws "," ws "\"confidence\"" ws ":" ws number ws "}" ws
opname     ::= "VmPush" | "VmPop" | "VmAdd" | "VmSub" | "VmMul" | "VmXor" | "VmAnd" | "VmOr"
             | "VmNot" | "VmNeg" | "VmShl" | "VmShr" | "VmJmp" | "VmJcc" | "VmCall" | "VmRet"
             | "VmLoad" | "VmStore" | "VmCmp" | "VmConv" | "VmNop" | "Unknown"
number     ::= "0" | "0." [0-9]+ | "1" | "1.0"
ws         ::= [ \t\n]*
"#;

/// GBNF grammar for protector triage JSON.
pub const GRAMMAR_TRIAGE_JSON: &str = r#"
root       ::= ws "{" ws "\"protector\"" ws ":" ws "\"" protname "\"" ws "," ws "\"confidence\"" ws ":" ws number ws "}" ws
protname   ::= [a-zA-Z0-9_./ -]+
number     ::= "0" | "0." [0-9]+ | "1" | "1.0"
ws         ::= [ \t\n]*
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammars_are_nonempty() {
        assert!(!GRAMMAR_MBA_SEXPR.is_empty());
        assert!(!GRAMMAR_HANDLER_JSON.is_empty());
        assert!(!GRAMMAR_TRIAGE_JSON.is_empty());
    }
}
