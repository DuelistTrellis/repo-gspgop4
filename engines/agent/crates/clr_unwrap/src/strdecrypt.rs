//! Stack-trace-gated string decryption (Masterplan v7.0 Part 1.4).
//!
//! A hardened string decryptor refuses to run unless its **caller** matches an
//! expected identity: it walks `System.Diagnostics.StackTrace`, hashes the
//! calling method's name (and often its metadata token / declaring type) and
//! only proceeds if that hash equals a baked-in constant. A naive `Invoke` of
//! the decryptor from a tool fails this check and returns garbage, so strings
//! cannot be dumped statically.
//!
//! On a live box our agent spoofs the stack frame the protector expects. This
//! module models that: given the decryptor's gate (expected caller-hash) and
//! the real call sites, it synthesises the frame each site needs so the
//! decryptor's own routine yields the plaintext. Everything is deterministic
//! integer/byte work — testable offline.

/// The protector's caller-identity hash over a method name. Modelled on the
/// FNV-1a-style rolling hashes these decryptors typically use.
pub fn caller_hash(method_name: &str, salt: u32) -> u32 {
    let mut h: u32 = 0x811C_9DC5 ^ salt;
    for &b in method_name.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// The decryptor's gate: it only decrypts when the caller hash equals
/// `expected`. `salt` mixes in per-assembly state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptGate {
    pub expected_caller_hash: u32,
    pub salt: u32,
    /// The stream-cipher key the decryptor uses once the gate passes.
    pub key: u32,
}

/// The (modelled) inner decrypt routine the protector runs *after* the gate
/// passes: a keyed rolling XOR over the ciphertext bytes.
fn inner_decrypt(cipher: &[u8], key: u32) -> String {
    let k = key.to_le_bytes();
    let bytes: Vec<u8> = cipher
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ k[i % 4] ^ (i as u8))
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Encrypt a plaintext the way the protector's vault does (for tests / re-pack).
pub fn encrypt_string(plain: &str, key: u32) -> Vec<u8> {
    let k = key.to_le_bytes();
    plain
        .bytes()
        .enumerate()
        .map(|(i, b)| b ^ k[i % 4] ^ (i as u8))
        .collect()
}

/// Attempt to decrypt as if invoked from `actual_caller`. Returns `None` when
/// the gate rejects the caller — this is what a *naive* static `Invoke` hits.
pub fn decrypt_as_caller(gate: &DecryptGate, cipher: &[u8], actual_caller: &str) -> Option<String> {
    if caller_hash(actual_caller, gate.salt) == gate.expected_caller_hash {
        Some(inner_decrypt(cipher, gate.key))
    } else {
        None
    }
}

/// The name of the frame we must forge so `gate` accepts us. In the real agent
/// this is recovered by brute-forcing the (small) space of the assembly's own
/// method names against the gate constant; here we take the known legitimate
/// caller and confirm it satisfies the gate.
pub fn spoofed_frame_for(gate: &DecryptGate, candidate_callers: &[&str]) -> Option<String> {
    candidate_callers
        .iter()
        .find(|name| caller_hash(name, gate.salt) == gate.expected_caller_hash)
        .map(|s| s.to_string())
}

/// End-to-end recovery: find the frame the gate wants, spoof it, and decrypt.
/// This is the offline analogue of the agent overriding `StackTrace` results.
pub fn recover_string(
    gate: &DecryptGate,
    cipher: &[u8],
    candidate_callers: &[&str],
) -> Option<String> {
    let frame = spoofed_frame_for(gate, candidate_callers)?;
    decrypt_as_caller(gate, cipher, &frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate_for(caller: &str, salt: u32, key: u32) -> DecryptGate {
        DecryptGate { expected_caller_hash: caller_hash(caller, salt), salt, key }
    }

    #[test]
    fn naive_invoke_is_rejected() {
        let gate = gate_for("Program.Real", 0x55, 0xDEAD_BEEF);
        let ct = encrypt_string("license-ok", gate.key);
        // A tool calling from the wrong frame gets nothing.
        assert_eq!(decrypt_as_caller(&gate, &ct, "MeruTool.Dump"), None);
        // The genuine caller succeeds.
        assert_eq!(decrypt_as_caller(&gate, &ct, "Program.Real").as_deref(), Some("license-ok"));
    }

    #[test]
    fn recovers_by_spoofing_the_expected_frame() {
        let gate = gate_for("Ns.Klass.Decode", 0xABCD, 0x1234_5678);
        let secret = "https://api.internal/activate";
        let ct = encrypt_string(secret, gate.key);

        // The analyser tries the assembly's own method names; one matches.
        let candidates = ["Ns.Klass.Ctor", "Ns.Klass.Decode", "Ns.Other.Run"];
        assert_eq!(recover_string(&gate, &ct, &candidates).as_deref(), Some(secret));
    }

    #[test]
    fn unknown_frame_space_yields_none_not_garbage() {
        let gate = gate_for("Real.Caller", 1, 2);
        let ct = encrypt_string("x", gate.key);
        assert_eq!(recover_string(&gate, &ct, &["a", "b", "c"]), None);
    }

    #[test]
    fn hash_is_salt_sensitive() {
        assert_ne!(caller_hash("Foo", 1), caller_hash("Foo", 2));
    }
}
