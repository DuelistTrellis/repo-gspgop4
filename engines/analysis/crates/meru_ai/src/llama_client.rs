//! HTTP client for a local llama.cpp server (OpenAI-compatible API).
//!
//! The server runs on `127.0.0.1` (no network egress), serves GGUF models, and
//! supports grammar-constrained generation via GBNF. This client sends requests
//! with `temperature=0` and a fixed seed for deterministic output.

use crate::cache::ResponseCache;
use crate::grammars;
use crate::hypothesizer::{Hypothesis, Hypothesizer};

/// Client for a local llama.cpp server exposing the `/v1/completions` endpoint.
pub struct LlamaCppClient {
    base_url: String,
    cache: ResponseCache,
    seed: u64,
    max_tokens: u32,
    timeout_ms: u64,
}

impl LlamaCppClient {
    /// Create a client pointing at `base_url` (e.g. `http://127.0.0.1:8080`).
    pub fn new(base_url: &str) -> Self {
        LlamaCppClient {
            base_url: base_url.trim_end_matches('/').to_string(),
            cache: ResponseCache::new(),
            seed: 42,
            max_tokens: 512,
            timeout_ms: 30_000,
        }
    }

    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn cache(&self) -> &ResponseCache {
        &self.cache
    }

    /// Send a completion request with the given prompt and GBNF grammar.
    fn complete(&self, role: &str, prompt: &str, grammar: &str) -> Option<Hypothesis> {
        if let Some(cached) = self.cache.get(role, prompt) {
            return Some(cached);
        }

        let body = serde_json::json!({
            "prompt": prompt,
            "temperature": 0.0,
            "seed": self.seed,
            "n_predict": self.max_tokens,
            "grammar": grammar,
            "stream": false,
        });

        let url = format!("{}/completion", self.base_url);
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_millis(self.timeout_ms))
            .build()
            .ok()?;
        let resp = client.post(&url).json(&body).send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json: serde_json::Value = resp.json().ok()?;
        let content = json.get("content")?.as_str()?.trim().to_string();
        if content.is_empty() {
            return None;
        }

        let hypothesis = Hypothesis {
            content,
            confidence: 0.0, // llama.cpp doesn't expose per-response confidence
            cached: false,
        };
        self.cache.put(role, prompt, &hypothesis);
        Some(hypothesis)
    }

    /// Ping the server health endpoint.
    fn ping(&self) -> bool {
        let url = format!("{}/health", self.base_url);
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_millis(2_000))
            .build();
        match client {
            Ok(c) => c.get(&url).send().map(|r| r.status().is_success()).unwrap_or(false),
            Err(_) => false,
        }
    }
}

impl Hypothesizer for LlamaCppClient {
    fn simplify_expr(&self, sexpr: &str) -> Option<Hypothesis> {
        let prompt = format!(
            "Simplify this boolean-arithmetic expression to its minimal equivalent form. \
             Output ONLY the simplified S-expression, nothing else.\n\n{sexpr}"
        );
        self.complete("mba", &prompt, grammars::GRAMMAR_MBA_SEXPR)
    }

    fn classify_handler(&self, bytecode: &[u8]) -> Option<Hypothesis> {
        let hex: String = bytecode.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        let prompt = format!(
            "Classify this VM handler bytecode into a semantic opcode. \
             Output ONLY a JSON object with \"op\" and \"confidence\".\n\n{hex}"
        );
        self.complete("handler", &prompt, grammars::GRAMMAR_HANDLER_JSON)
    }

    fn explain_method(&self, il_text: &str) -> Option<Hypothesis> {
        let prompt = format!(
            "Explain what this CIL/.NET method does in one sentence and suggest \
             a descriptive name. Output a short JSON.\n\n{il_text}"
        );
        // No strict grammar for explanation — free-form JSON.
        self.complete("explain", &prompt, "")
    }

    fn is_available(&self) -> bool {
        self.ping()
    }

    fn backend_name(&self) -> &str {
        "llama.cpp"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_creation() {
        let c = LlamaCppClient::new("http://127.0.0.1:8080")
            .with_seed(123)
            .with_max_tokens(256)
            .with_timeout_ms(5000);
        assert_eq!(c.base_url, "http://127.0.0.1:8080");
        assert_eq!(c.seed, 123);
        assert_eq!(c.max_tokens, 256);
        assert_eq!(c.timeout_ms, 5000);
        // Server not running in test env — is_available returns false.
        assert!(!c.is_available());
        assert_eq!(c.backend_name(), "llama.cpp");
    }

    #[test]
    fn offline_returns_none() {
        let c = LlamaCppClient::new("http://127.0.0.1:19999");
        assert!(c.simplify_expr("(+ x y)").is_none());
        assert!(c.classify_handler(&[0x90]).is_none());
    }
}
