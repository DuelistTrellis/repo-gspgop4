//! Dynamic proxy-delegate collapsing (Masterplan v7.0 Part 1.3).
//!
//! Protectors replace direct `call`s with an indirection through a table of
//! `DynamicMethod`/delegate slots that is populated in the class `.cctor` by an
//! obfuscated arithmetic. Statically you only see `invoke(slot_i)`; the real
//! target `mdMethodDef` is hidden behind the initialiser math.
//!
//! On a live box our agent watches `System.Reflection.Emit.DynamicMethod`
//! creation via `ClrMD` and maps each created token to its call sites. This
//! module is the **offline model**: given the (recovered) `.cctor` initialiser
//! program and the call sites, it evaluates the slot→target mapping and rewrites
//! every indirect `invoke` back into a direct `call` — exactly the inlining the
//! agent hands to `AsmResolver`.
//!
//! Pure integer logic — unit-tested anywhere.

use std::collections::BTreeMap;

/// One initialiser step from the `.cctor`: slot `slot` is bound to the method
/// token produced by de-obfuscating `enc` with `key` (protectors XOR/add the
/// real token so it never appears literally in metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitStep {
    pub slot: u32,
    pub enc: u32,
    pub key: u32,
}

/// The recovered delegate table: slot → real target `mdMethodDef` token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegateTable {
    pub map: BTreeMap<u32, u32>,
}

impl DelegateTable {
    pub fn target(&self, slot: u32) -> Option<u32> {
        self.map.get(&slot).copied()
    }
}

/// De-obfuscate one encoded token. Modelled as the protector's reversible
/// transform `token = rotl(enc ^ key, 8) .+ key`; the point is that the literal
/// token is never present until this runs.
pub fn decode_token(enc: u32, key: u32) -> u32 {
    (enc ^ key).rotate_left(8).wrapping_add(key)
}

/// Evaluate the `.cctor` initialiser program into a concrete delegate table.
pub fn build_table(init: &[InitStep]) -> DelegateTable {
    let mut map = BTreeMap::new();
    for step in init {
        map.insert(step.slot, decode_token(step.enc, step.key));
    }
    DelegateTable { map }
}

/// An indirect call site seen by the static analyser: "invoke delegate slot N".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSite {
    /// IL offset of the `callvirt Invoke` (for reporting / patching).
    pub il_offset: u32,
    pub slot: u32,
}

/// The result of collapsing one call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collapsed {
    /// Rewrite the indirect invoke at `il_offset` into `call <target>`.
    Direct { il_offset: u32, target: u32 },
    /// Slot had no initialiser — left as-is (do not fabricate a target).
    Unresolved { il_offset: u32, slot: u32 },
}

/// Collapse every indirect call site back to a direct call using `table`.
pub fn collapse(table: &DelegateTable, sites: &[CallSite]) -> Vec<Collapsed> {
    sites
        .iter()
        .map(|s| match table.target(s.slot) {
            Some(target) => Collapsed::Direct { il_offset: s.il_offset, target },
            None => Collapsed::Unresolved { il_offset: s.il_offset, slot: s.slot },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_is_deterministic_and_hides_literal() {
        let target = decode_token(0xDEAD_BEEF, 0x1234_5678);
        assert_eq!(target, decode_token(0xDEAD_BEEF, 0x1234_5678));
        // The encoded form is not the token.
        assert_ne!(target, 0xDEAD_BEEF);
    }

    #[test]
    fn builds_table_from_cctor() {
        let init = [
            InitStep { slot: 0, enc: 0x0000_1000, key: 0xABAB },
            InitStep { slot: 1, enc: 0x0000_2000, key: 0xCDCD },
        ];
        let table = build_table(&init);
        assert_eq!(table.target(0), Some(decode_token(0x1000, 0xABAB)));
        assert_eq!(table.target(1), Some(decode_token(0x2000, 0xCDCD)));
        assert_eq!(table.target(2), None);
    }

    #[test]
    fn collapses_indirect_calls_to_direct() {
        let init = [InitStep { slot: 5, enc: 0x0600_00AA, key: 0x42 }];
        let table = build_table(&init);
        let want = decode_token(0x0600_00AA, 0x42);
        let sites = [
            CallSite { il_offset: 0x10, slot: 5 },
            CallSite { il_offset: 0x2c, slot: 99 }, // no initialiser
        ];
        let out = collapse(&table, &sites);
        assert_eq!(out[0], Collapsed::Direct { il_offset: 0x10, target: want });
        assert_eq!(out[1], Collapsed::Unresolved { il_offset: 0x2c, slot: 99 });
    }
}
