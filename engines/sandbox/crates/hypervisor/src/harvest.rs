//! L1/L2 cache key harvester — Masterplan v7.0 Innovation VII, host-testable
//! model.
//!
//! Protectors decrypt sections/Costura archives in memory for microseconds and
//! then `ZeroMemory` the key. But while the crypto instructions run (AES-NI,
//! XOR chains) the key bytes are resident in the cache. Using the PMU and EPT
//! events on page-clears, the VMM snapshots the cache line the instant a crypto
//! instruction touches it — grabbing the key *before* the protector wipes it.
//!
//! This models the capture policy: crypto-touch events snapshot candidate key
//! buffers (filtered to plausible AES key sizes / non-trivial XOR keys), and a
//! subsequent `ZeroMemory` cannot un-capture what was already harvested. The
//! hardware PMU counters and the EPT page-clear trap live in `ring_minus1`.

/// The crypto primitive whose operand we intercepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoOp {
    /// AES-NI round (`aesenc`/`aeskeygenassist`) — operand is a round/master key.
    AesNi,
    /// Rolling XOR decryptor — operand is the XOR key stream.
    XorChain,
}

/// A key snapshot taken at the moment of a crypto instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedKey {
    pub op: CryptoOp,
    pub addr: u64,
    pub bytes: Vec<u8>,
}

/// The harvester. Retains everything it captured even after the guest zeroes
/// the live buffer.
#[derive(Debug, Default)]
pub struct KeyHarvester {
    captured: Vec<CapturedKey>,
    ignored: u64,
}

/// Plausible AES key lengths (128/192/256-bit).
const AES_KEY_LENS: &[usize] = &[16, 24, 32];

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

impl KeyHarvester {
    pub fn new() -> Self {
        KeyHarvester::default()
    }

    /// A crypto instruction touched `bytes` at `addr`. Returns `true` if it was
    /// captured as a candidate key. Trivial (all-zero) buffers and AES operands
    /// of implausible size are rejected to keep the harvest clean.
    pub fn on_crypto_touch(&mut self, op: CryptoOp, addr: u64, bytes: &[u8]) -> bool {
        let plausible = match op {
            CryptoOp::AesNi => AES_KEY_LENS.contains(&bytes.len()) && !is_all_zero(bytes),
            CryptoOp::XorChain => !bytes.is_empty() && !is_all_zero(bytes),
        };
        if !plausible {
            self.ignored += 1;
            return false;
        }
        // De-dup identical captures at the same address/op.
        if self.captured.iter().any(|k| k.addr == addr && k.op == op && k.bytes == bytes) {
            return false;
        }
        self.captured.push(CapturedKey { op, addr, bytes: bytes.to_vec() });
        true
    }

    /// The guest wiped `[addr, addr+len)`. This does NOT remove anything already
    /// captured — that is the whole point of harvesting before the wipe.
    pub fn on_zeromemory(&mut self, _addr: u64, _len: usize) {
        // no-op on captured store; models "too late to un-capture"
    }

    pub fn keys(&self) -> &[CapturedKey] {
        &self.captured
    }

    pub fn ignored(&self) -> u64 {
        self.ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_aes_key_before_zeromemory() {
        let mut h = KeyHarvester::new();
        let key: Vec<u8> = (1..=16).collect(); // 128-bit
        assert!(h.on_crypto_touch(CryptoOp::AesNi, 0x5000, &key));
        // Protector wipes the live buffer microseconds later.
        h.on_zeromemory(0x5000, 16);
        assert_eq!(h.keys().len(), 1);
        assert_eq!(h.keys()[0].bytes, key); // still recovered
    }

    #[test]
    fn rejects_implausible_aes_operands() {
        let mut h = KeyHarvester::new();
        assert!(!h.on_crypto_touch(CryptoOp::AesNi, 0x1, &[1, 2, 3])); // wrong size
        assert!(!h.on_crypto_touch(CryptoOp::AesNi, 0x2, &[0u8; 16])); // all zero
        assert_eq!(h.keys().len(), 0);
        assert_eq!(h.ignored(), 2);
    }

    #[test]
    fn captures_xor_stream_and_dedups() {
        let mut h = KeyHarvester::new();
        let k = b"s3cr3t-xor-key";
        assert!(h.on_crypto_touch(CryptoOp::XorChain, 0x900, k));
        assert!(!h.on_crypto_touch(CryptoOp::XorChain, 0x900, k)); // dup ignored
        assert_eq!(h.keys().len(), 1);
    }

    #[test]
    fn distinct_addresses_are_separate_keys() {
        let mut h = KeyHarvester::new();
        let a: Vec<u8> = (0..32).collect();
        let b: Vec<u8> = (32..64).collect();
        assert!(h.on_crypto_touch(CryptoOp::AesNi, 0x10, &a));
        assert!(h.on_crypto_touch(CryptoOp::AesNi, 0x40, &b));
        assert_eq!(h.keys().len(), 2);
    }
}
