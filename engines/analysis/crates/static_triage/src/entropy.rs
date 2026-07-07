//! Shannon entropy over a byte slice (0.0 – 8.0 bits/byte).

/// Shannon entropy in bits per byte. Empty input is 0.0.
pub fn shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        h -= p * p.log2();
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_zero() {
        assert_eq!(shannon(&[]), 0.0);
    }

    #[test]
    fn single_symbol_is_zero() {
        assert_eq!(shannon(&[0x41; 4096]), 0.0);
    }

    #[test]
    fn uniform_bytes_is_eight() {
        let all: Vec<u8> = (0..=255u16).map(|b| b as u8).collect();
        // every symbol once → 8 bits/byte.
        assert!((shannon(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn text_is_mid_range() {
        let h = shannon(b"the quick brown fox jumps over the lazy dog");
        assert!(h > 3.0 && h < 5.0, "h={h}");
    }
}
