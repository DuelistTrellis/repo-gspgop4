//! NecroBit / IL-method-stripping recovery (Masterplan v7.0 Part 1.1).
//!
//! NecroBit-class protectors (.NET Reactor 6.x–8.x) strip the real IL out of the
//! `#~` method-body region and leave a **stub** in its place — typically a tiny
//! body that just `ret`s or `throw`s. The genuine IL is encrypted and parked in
//! a resource blob; at run time a JIT hook (`compileMethod`) decrypts it, hands
//! it to the JIT, then wipes the region.
//!
//! On a live box our `NrsAgent` CLR profiler grabs the plaintext IL at
//! `JITCompilationStarted`. This module is the **static / offline** model of the
//! same recovery so the logic is unit-testable on any host: it
//!   1. parses an ECMA-335 method body header ([`parse_method_body`]),
//!   2. recognises a stripped stub ([`is_stub_body`]),
//!   3. decrypts a parked IL blob with the protector's (modelled) stream cipher
//!      ([`decrypt_il`]), and
//!   4. verifies the recovered bytes are themselves a well-formed method body,
//!      refusing to reinsert garbage ([`recover_method`]).
//!
//! No runtime, no Windows — pure byte manipulation.

/// The two ECMA-335 II.25.4 method-body header formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderKind {
    /// 1-byte header, `(code_size << 2) | 0x2`, code_size < 64, no locals.
    Tiny,
    /// 12-byte header (flags `0x3`), explicit max-stack / code-size / locals tok.
    Fat,
}

/// A parsed method body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodBody {
    pub kind: HeaderKind,
    pub max_stack: u16,
    pub code_size: u32,
    pub local_var_sig_tok: u32,
    /// The raw IL opcodes (exactly `code_size` bytes).
    pub code: Vec<u8>,
}

/// A subset of IL opcodes we recognise for stub / validity classification.
pub mod op {
    pub const NOP: u8 = 0x00;
    pub const LDNULL: u8 = 0x14;
    pub const THROW: u8 = 0x7a;
    pub const RET: u8 = 0x2a;
}

/// Parse a method body (tiny or fat header). Returns `None` if the header or the
/// declared code length does not fit inside `bytes`.
pub fn parse_method_body(bytes: &[u8]) -> Option<MethodBody> {
    let first = *bytes.first()?;
    match first & 0x3 {
        0x2 => {
            // Tiny: high 6 bits are the code size.
            let code_size = (first >> 2) as u32;
            let code = bytes.get(1..1 + code_size as usize)?.to_vec();
            Some(MethodBody {
                kind: HeaderKind::Tiny,
                max_stack: 8, // tiny bodies get the default max-stack of 8
                code_size,
                local_var_sig_tok: 0,
                code,
            })
        }
        0x3 => {
            // Fat: flags+size (2, low 12 = flags, high 4 = dword header size),
            // max_stack(2), code_size(4), local_var_sig_tok(4).
            if bytes.len() < 12 {
                return None;
            }
            let max_stack = u16::from_le_bytes([bytes[2], bytes[3]]);
            let code_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let local_var_sig_tok = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            let code = bytes.get(12..12 + code_size as usize)?.to_vec();
            Some(MethodBody {
                kind: HeaderKind::Fat,
                max_stack,
                code_size,
                local_var_sig_tok,
                code,
            })
        }
        _ => None,
    }
}

/// Is this body a stripped stub rather than real code? NecroBit stubs are the
/// smallest legal bodies the runtime will accept for a method it never intends
/// to actually run before the JIT hook swaps in the real IL:
///   * `ret` (void stub),
///   * `ldnull; throw` (the classic "this method was stripped" body),
///   * a body of only `nop`s / empty.
pub fn is_stub_body(body: &MethodBody) -> bool {
    match body.code.as_slice() {
        [] => true,
        [op::RET] => true,
        [op::LDNULL, op::THROW] => true,
        code => code.iter().all(|&b| b == op::NOP),
    }
}

/// The (modelled) IL vault cipher. Real protectors use AES/RC4-family stream
/// ciphers keyed per-method; we model a keyed rolling-XOR so the *recovery
/// pipeline* — locate → decrypt → re-validate — is exercised end to end without
/// pulling in a crypto dependency. `key` is the per-method key material,
/// `nonce` the method token (so two methods with the same key decrypt
/// differently, as in the real design).
pub fn decrypt_il(blob: &[u8], key: &[u8], nonce: u32) -> Vec<u8> {
    if key.is_empty() {
        return blob.to_vec();
    }
    let n = nonce.to_le_bytes();
    blob.iter()
        .enumerate()
        .map(|(i, &b)| {
            let k = key[i % key.len()];
            let roll = (i as u8).wrapping_mul(31);
            b ^ k ^ n[i % 4] ^ roll
        })
        .collect()
}

/// Symmetric encryption helper (same keystream) — used by tests and by tools
/// that want to re-park a body. XOR stream ciphers are their own inverse.
pub fn encrypt_il(plain: &[u8], key: &[u8], nonce: u32) -> Vec<u8> {
    decrypt_il(plain, key, nonce)
}

/// FNV-1a integrity tag over the plaintext body. Real IL vaults are
/// authenticated (a MAC/checksum accompanies the ciphertext) precisely so a
/// wrong key produces a *rejected* blob rather than plausible-looking garbage.
pub fn checksum(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Package a plaintext body into a parked vault entry: `[u32 checksum][cipher]`.
pub fn pack_vault(plain: &[u8], key: &[u8], nonce: u32) -> Vec<u8> {
    let mut v = checksum(plain).to_le_bytes().to_vec();
    v.extend_from_slice(&encrypt_il(plain, key, nonce));
    v
}

/// Outcome of a recovery attempt for one method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    /// Body was genuine code, nothing to do.
    NotStripped,
    /// Stub recognised and the parked blob decrypted to a valid body.
    Recovered(MethodBody),
    /// Stub recognised but the decrypted blob was not a valid method body — we
    /// refuse to reinsert it (wrong key / corrupt vault).
    DecryptFailed,
}

/// Full recovery for one method: if `stub_bytes` is a stripped stub, decrypt the
/// parked `vault_blob` (`[u32 checksum][cipher]`), verify its integrity tag, and
/// re-parse it; only accept a result whose checksum matches *and* is itself a
/// well-formed, non-stub method body. A wrong key fails the checksum and is
/// refused rather than reinserted.
pub fn recover_method(stub_bytes: &[u8], vault_blob: &[u8], key: &[u8], token: u32) -> Recovery {
    let stub = match parse_method_body(stub_bytes) {
        Some(b) => b,
        None => return Recovery::DecryptFailed,
    };
    if !is_stub_body(&stub) {
        return Recovery::NotStripped;
    }
    let (tag, cipher) = match vault_blob.split_first_chunk::<4>() {
        Some((t, rest)) => (u32::from_le_bytes(*t), rest),
        None => return Recovery::DecryptFailed,
    };
    let plain = decrypt_il(cipher, key, token);
    if checksum(&plain) != tag {
        return Recovery::DecryptFailed;
    }
    match parse_method_body(&plain) {
        Some(body) if !is_stub_body(&body) => Recovery::Recovered(body),
        _ => Recovery::DecryptFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny(code: &[u8]) -> Vec<u8> {
        let mut v = vec![((code.len() as u8) << 2) | 0x2];
        v.extend_from_slice(code);
        v
    }

    fn fat(max_stack: u16, locals: u32, code: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0x3003u16.to_le_bytes()); // flags 0x3, hdr size 3 dwords
        v.extend_from_slice(&max_stack.to_le_bytes());
        v.extend_from_slice(&(code.len() as u32).to_le_bytes());
        v.extend_from_slice(&locals.to_le_bytes());
        v.extend_from_slice(code);
        v
    }

    #[test]
    fn parses_tiny_and_fat() {
        let t = parse_method_body(&tiny(&[op::RET])).unwrap();
        assert_eq!(t.kind, HeaderKind::Tiny);
        assert_eq!(t.code, vec![op::RET]);

        let real = [0x00, 0x16, 0x0a, op::RET]; // nop; ldc.i4.0; stloc.0; ret
        let f = parse_method_body(&fat(2, 0x1100_0001, &real)).unwrap();
        assert_eq!(f.kind, HeaderKind::Fat);
        assert_eq!(f.max_stack, 2);
        assert_eq!(f.code_size, real.len() as u32);
        assert_eq!(f.local_var_sig_tok, 0x1100_0001);
        assert_eq!(f.code, real);
    }

    #[test]
    fn rejects_truncated_body() {
        // Tiny header claims 5 bytes of code but none follow.
        assert!(parse_method_body(&[(5u8 << 2) | 0x2]).is_none());
        // Fat header truncated.
        assert!(parse_method_body(&[0x03, 0x30, 0x02]).is_none());
    }

    #[test]
    fn recognises_stubs_and_real_code() {
        assert!(is_stub_body(&parse_method_body(&tiny(&[op::RET])).unwrap()));
        assert!(is_stub_body(&parse_method_body(&tiny(&[op::LDNULL, op::THROW])).unwrap()));
        assert!(is_stub_body(&parse_method_body(&tiny(&[op::NOP, op::NOP])).unwrap()));
        // Real code (ldc.i4.1; ret) is not a stub.
        assert!(!is_stub_body(&parse_method_body(&tiny(&[0x17, op::RET])).unwrap()));
    }

    #[test]
    fn decrypt_is_inverse_of_encrypt() {
        let plain = fat(2, 0, &[0x00, 0x17, 0x0a, op::RET]);
        let key = b"reactor-key";
        let ct = encrypt_il(&plain, key, 0x0600_00AB);
        assert_ne!(ct, plain);
        assert_eq!(decrypt_il(&ct, key, 0x0600_00AB), plain);
    }

    #[test]
    fn full_recovery_of_a_stripped_method() {
        // The genuine body the protector hid.
        let original = fat(3, 0x1100_0002, &[0x00, 0x17, 0x0a, 0x06, op::RET]);
        let key = b"NrsAgent";
        let token = 0x0600_1234;
        let vault = pack_vault(&original, key, token);

        // On disk the method carries only a `ldnull; throw` stub.
        let stub = tiny(&[op::LDNULL, op::THROW]);

        match recover_method(&stub, &vault, key, token) {
            Recovery::Recovered(body) => {
                let want = parse_method_body(&original).unwrap();
                assert_eq!(body, want);
                assert!(!is_stub_body(&body));
            }
            other => panic!("expected recovery, got {other:?}"),
        }
    }

    #[test]
    fn wrong_key_is_refused_not_reinserted() {
        let original = fat(2, 0, &[0x00, 0x17, 0x0a, op::RET]);
        let vault = pack_vault(&original, b"correct-key", 0x0600_0001);
        let stub = tiny(&[op::RET]);
        // Wrong key → decrypted bytes are not a valid body → refuse.
        assert_eq!(
            recover_method(&stub, &vault, b"WRONG", 0x0600_0001),
            Recovery::DecryptFailed
        );
    }

    #[test]
    fn genuine_method_is_left_alone() {
        let real = tiny(&[0x17, op::RET]); // ldc.i4.1; ret
        assert_eq!(recover_method(&real, b"", b"k", 0), Recovery::NotStripped);
    }
}
