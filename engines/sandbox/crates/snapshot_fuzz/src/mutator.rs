//! Input mutation strategies (AFL-style "havoc" plus a few deterministic passes).
//! A mutator takes a parent input from the corpus and produces a new candidate to
//! feed to one snapshot-fuzz iteration.

use crate::rng::Rng;

/// "Interesting" byte/word values that frequently trip boundary bugs.
const INTERESTING_8: [u8; 9] = [0x00, 0x01, 0x10, 0x20, 0x40, 0x7f, 0x80, 0xef, 0xff];
const INTERESTING_16: [u16; 6] = [0x0000, 0x007f, 0x0080, 0x00ff, 0x7fff, 0xffff];

/// Upper bound on how large a mutated input may grow.
pub const MAX_INPUT: usize = 64 * 1024;

/// Apply a random stack of havoc mutations to `input`, returning a new buffer.
/// The number of stacked edits scales with a random power so most candidates are
/// small perturbations while a few are heavily rewritten.
pub fn havoc(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = input.to_vec();
    if out.is_empty() {
        out.push(rng.byte());
    }
    let stacks = 1 << rng.below(5); // 1,2,4,8,16 edits
    for _ in 0..stacks {
        apply_one(&mut out, rng);
        if out.len() > MAX_INPUT {
            out.truncate(MAX_INPUT);
        }
    }
    out
}

fn apply_one(out: &mut Vec<u8>, rng: &mut Rng) {
    // 8 strategies, chosen uniformly.
    match rng.below(8) {
        0 => {
            // Flip a single bit.
            let bit = rng.below(out.len() * 8);
            out[bit / 8] ^= 1 << (bit % 8);
        }
        1 => {
            // Set a byte to a random value.
            let i = rng.below(out.len());
            out[i] = rng.byte();
        }
        2 => {
            // Set a byte to an "interesting" value.
            let i = rng.below(out.len());
            out[i] = INTERESTING_8[rng.below(INTERESTING_8.len())];
        }
        3 => {
            // Overwrite an aligned-ish word with an interesting 16-bit value.
            if out.len() >= 2 {
                let i = rng.below(out.len() - 1);
                let v = INTERESTING_16[rng.below(INTERESTING_16.len())];
                out[i] = (v & 0xff) as u8;
                out[i + 1] = (v >> 8) as u8;
            }
        }
        4 => {
            // Add/subtract a small delta from a byte.
            let i = rng.below(out.len());
            let delta = (rng.below(35) as i32) - 17;
            out[i] = (out[i] as i32).wrapping_add(delta) as u8;
        }
        5 => {
            // Insert a run of bytes.
            let i = rng.below(out.len() + 1);
            let n = 1 + rng.below(16);
            let b = rng.byte();
            for k in 0..n {
                if out.len() >= MAX_INPUT {
                    break;
                }
                out.insert(i + k.min(out.len() - i.min(out.len())), b);
            }
        }
        6 => {
            // Delete a run of bytes (never empty the buffer entirely).
            if out.len() > 1 {
                let n = 1 + rng.below(out.len() / 2);
                let i = rng.below(out.len() - n + 1);
                out.drain(i..i + n);
            }
        }
        _ => {
            // Duplicate a chunk (grows the input, exercises length handling).
            if !out.is_empty() {
                let n = 1 + rng.below(out.len().min(64));
                let src = rng.below(out.len() - n + 1);
                let chunk: Vec<u8> = out[src..src + n].to_vec();
                let dst = rng.below(out.len() + 1);
                for (k, byte) in chunk.into_iter().enumerate() {
                    if out.len() >= MAX_INPUT {
                        break;
                    }
                    out.insert((dst + k).min(out.len()), byte);
                }
            }
        }
    }
}

/// Splice two parents at a random cut point — cheap "crossover" that recombines
/// coverage-distinct inputs.
pub fn splice(a: &[u8], b: &[u8], rng: &mut Rng) -> Vec<u8> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let cut_a = rng.below(a.len());
    let cut_b = rng.below(b.len());
    let mut out = Vec::with_capacity(cut_a + (b.len() - cut_b));
    out.extend_from_slice(&a[..cut_a]);
    out.extend_from_slice(&b[cut_b..]);
    if out.len() > MAX_INPUT {
        out.truncate(MAX_INPUT);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn havoc_is_deterministic() {
        let seed = b"the quick brown fox";
        let mut r1 = Rng::new(99);
        let mut r2 = Rng::new(99);
        assert_eq!(havoc(seed, &mut r1), havoc(seed, &mut r2));
    }

    #[test]
    fn havoc_never_exceeds_max() {
        let mut rng = Rng::new(3);
        let seed = vec![0xAAu8; MAX_INPUT];
        for _ in 0..200 {
            let m = havoc(&seed, &mut rng);
            assert!(m.len() <= MAX_INPUT);
        }
    }

    #[test]
    fn havoc_handles_empty_input() {
        let mut rng = Rng::new(5);
        let m = havoc(&[], &mut rng);
        assert!(!m.is_empty());
    }

    #[test]
    fn havoc_usually_changes_input() {
        let mut rng = Rng::new(11);
        let seed = vec![0u8; 64];
        let mut changed = 0;
        for _ in 0..100 {
            if havoc(&seed, &mut rng) != seed {
                changed += 1;
            }
        }
        // The vast majority of havoc rounds must perturb the input.
        assert!(changed > 90, "only {changed}/100 mutations changed the input");
    }

    #[test]
    fn splice_joins_both_parents() {
        let mut rng = Rng::new(1);
        let a = vec![1u8; 10];
        let b = vec![2u8; 10];
        let s = splice(&a, &b, &mut rng);
        assert!(!s.is_empty());
        assert!(s.len() <= MAX_INPUT);
    }

    #[test]
    fn splice_handles_empty() {
        let mut rng = Rng::new(1);
        assert_eq!(splice(&[], b"abc", &mut rng), b"abc");
        assert_eq!(splice(b"xyz", &[], &mut rng), b"xyz");
    }
}
