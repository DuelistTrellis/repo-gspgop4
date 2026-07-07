//! Managed→native code-generation routing (Masterplan v7.0 Part 1.2).
//!
//! Modern .NET Reactor (and CodeVirtualizer-style) protectors can compile a
//! managed method down to **native x86/x64** and leave only a thin managed
//! trampoline behind. Such a method cannot be recovered by the IL-vault path
//! ([`crate`]'s NecroBit model in `clr_unwrap`): there is no encrypted IL to
//! decrypt — the real logic lives in a native section and must be handed to the
//! native devirtualiser (D2) instead.
//!
//! Picking the wrong pipeline wastes time and produces garbage, so before
//! recovery D3 must decide, per method: *managed IL*, *stripped-IL (NecroBit)*,
//! or *native-compiled (route to native lifter)*. This module models that
//! routing decision from cheap structural facts — no runtime needed.

/// A named PE section with its executable flag, for RVA classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionRange {
    pub name: String,
    pub rva_start: u32,
    pub rva_end: u32,
    pub executable: bool,
}

impl SectionRange {
    fn contains(&self, rva: u32) -> bool {
        rva >= self.rva_start && rva < self.rva_end
    }
}

/// Structural facts about one method, as recovered by the static parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodFacts {
    /// Method token (for reporting).
    pub token: u32,
    /// The method has a real (non-stub) IL body.
    pub has_real_il: bool,
    /// A native entry RVA the trampoline jumps to, if the protector recorded
    /// one (e.g. a `calli`/`jmp` target or an implementation-map entry).
    pub native_entry_rva: Option<u32>,
}

/// Where recovery should send a method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Ordinary managed method — decompile the IL directly.
    Managed,
    /// IL body was stripped but no native target — recover via the NecroBit
    /// IL-vault path (`clr_unwrap::necrobit`).
    IlVault,
    /// The method is compiled to native code in an executable section — hand it
    /// to the native devirtualiser (D2).
    NativeLift,
    /// A native entry was claimed but it points outside any executable section
    /// — suspicious/corrupt; do not follow it.
    UnresolvedNativeEntry,
}

/// Decide the recovery route for one method given the section table.
pub fn route(facts: &MethodFacts, sections: &[SectionRange]) -> Route {
    match facts.native_entry_rva {
        Some(rva) => {
            if sections.iter().any(|s| s.executable && s.contains(rva)) {
                Route::NativeLift
            } else {
                Route::UnresolvedNativeEntry
            }
        }
        None if facts.has_real_il => Route::Managed,
        None => Route::IlVault,
    }
}

/// A routed method: its token paired with the chosen pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Routed {
    pub token: u32,
    pub route: Route,
}

/// Route a whole module.
pub fn route_all(methods: &[MethodFacts], sections: &[SectionRange]) -> Vec<Routed> {
    methods
        .iter()
        .map(|m| Routed { token: m.token, route: route(m, sections) })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sections() -> Vec<SectionRange> {
        vec![
            SectionRange { name: ".text".into(), rva_start: 0x2000, rva_end: 0x8000, executable: true },
            SectionRange { name: ".rdata".into(), rva_start: 0x8000, rva_end: 0xA000, executable: false },
        ]
    }

    #[test]
    fn managed_method_routes_to_managed() {
        let f = MethodFacts { token: 0x0600_0001, has_real_il: true, native_entry_rva: None };
        assert_eq!(route(&f, &sections()), Route::Managed);
    }

    #[test]
    fn stripped_il_routes_to_vault() {
        let f = MethodFacts { token: 0x0600_0002, has_real_il: false, native_entry_rva: None };
        assert_eq!(route(&f, &sections()), Route::IlVault);
    }

    #[test]
    fn native_entry_in_text_routes_to_native_lift() {
        let f = MethodFacts { token: 0x0600_0003, has_real_il: false, native_entry_rva: Some(0x2500) };
        assert_eq!(route(&f, &sections()), Route::NativeLift);
    }

    #[test]
    fn native_entry_outside_exec_section_is_unresolved() {
        // Points into .rdata (not executable).
        let f = MethodFacts { token: 0x0600_0004, has_real_il: false, native_entry_rva: Some(0x8100) };
        assert_eq!(route(&f, &sections()), Route::UnresolvedNativeEntry);
        // Points past every section.
        let g = MethodFacts { token: 0x0600_0005, has_real_il: false, native_entry_rva: Some(0xF000) };
        assert_eq!(route(&g, &sections()), Route::UnresolvedNativeEntry);
    }

    #[test]
    fn routes_a_whole_module() {
        let methods = vec![
            MethodFacts { token: 1, has_real_il: true, native_entry_rva: None },
            MethodFacts { token: 2, has_real_il: false, native_entry_rva: Some(0x3000) },
            MethodFacts { token: 3, has_real_il: false, native_entry_rva: None },
        ];
        let got = route_all(&methods, &sections());
        assert_eq!(got[0].route, Route::Managed);
        assert_eq!(got[1].route, Route::NativeLift);
        assert_eq!(got[2].route, Route::IlVault);
    }
}
