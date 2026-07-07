//! Generative hardware-identity synthesizer — Masterplan v8.0 Innovation XII
//! ("Zero-Day Evasion Mocking"), host-testable model.
//!
//! Protectors query unique hardware identifiers (disk serials via SMART, board
//! UUID, MAC addresses, WMI objects) and refuse to run if they see the tell-tale
//! constants of a virtual environment (VMware `00:05:69`, VirtualBox `08:00:27`,
//! QEMU `52:54:00`, serials like `VMware-`/`VBOX`). Instead of static stubs, the
//! `MeruKmon` driver answers with *freshly generated, format-valid* identifiers
//! that look like real consumer/industrial hardware, with noise in unused
//! fields.
//!
//! The kernel path hooks SMART/registry/WMI in `MeruKmon`; this module is the
//! deterministic (seeded) generator so the "looks real, isn't a VM" invariant is
//! unit-tested on any host.

/// A synthetic hardware identity handed to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareId {
    pub disk_serial: String,
    /// MAC as 6 octets.
    pub mac: [u8; 6],
    /// RFC-4122 v4 formatted system UUID.
    pub system_uuid: String,
    pub bios_vendor: String,
}

impl HardwareId {
    /// MAC in canonical `AA:BB:CC:DD:EE:FF` form.
    pub fn mac_string(&self) -> String {
        self.mac
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// OUI prefixes that scream "virtual machine" — a synthesized MAC must avoid all.
pub const VM_OUIS: &[[u8; 3]] = &[
    [0x00, 0x05, 0x69], // VMware
    [0x00, 0x0C, 0x29], // VMware
    [0x00, 0x50, 0x56], // VMware
    [0x08, 0x00, 0x27], // VirtualBox
    [0x52, 0x54, 0x00], // QEMU/KVM
    [0x00, 0x16, 0x3E], // Xen
    [0x00, 0x15, 0x5D], // Hyper-V
];

/// Realistic vendor OUIs to draw from (Dell, Intel, ASUS, Realtek, HP).
const REAL_OUIS: &[[u8; 3]] = &[
    [0x18, 0x03, 0x73], // Dell
    [0x3C, 0x97, 0x0E], // Wistron/Intel
    [0x1C, 0x87, 0x2C], // ASUSTek
    [0x00, 0xE0, 0x4C], // Realtek
    [0x98, 0x4F, 0xEE], // Intel
];

const BIOS_VENDORS: &[&str] = &[
    "American Megatrends Inc.",
    "Phoenix Technologies LTD",
    "Dell Inc.",
    "ASUSTeK COMPUTER INC.",
];

/// A tiny seeded PRNG (SplitMix64) — no external deps, fully reproducible so the
/// generator can be unit-tested and so a run can be replayed from its seed.
#[derive(Debug, Clone)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng { state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15) }
    }
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

/// Synthesize a plausible, non-VM hardware identity from `seed`.
pub fn synthesize(seed: u64) -> HardwareId {
    let mut rng = Rng::new(seed);

    // Disk serial: uppercase alphanumeric, 12 chars (WD/Seagate style).
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let disk_serial: String = (0..12)
        .map(|_| ALNUM[rng.below(ALNUM.len())] as char)
        .collect();

    // MAC: pick a real OUI, random device part; unicast + globally-administered.
    let oui = REAL_OUIS[rng.below(REAL_OUIS.len())];
    let mut mac = [oui[0], oui[1], oui[2], rng.byte(), rng.byte(), rng.byte()];
    mac[0] &= 0xFE; // clear multicast bit
    mac[0] &= 0xFD; // clear locally-administered bit

    // UUID v4.
    let mut b = [0u8; 16];
    for x in b.iter_mut() {
        *x = rng.byte();
    }
    b[6] = (b[6] & 0x0F) | 0x40; // version 4
    b[8] = (b[8] & 0x3F) | 0x80; // variant 10
    let system_uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    );

    let bios_vendor = BIOS_VENDORS[rng.below(BIOS_VENDORS.len())].to_string();

    HardwareId { disk_serial, mac, system_uuid, bios_vendor }
}

/// True if a MAC's OUI matches a known virtual-machine vendor.
pub fn is_vm_mac(mac: &[u8; 6]) -> bool {
    let oui = [mac[0], mac[1], mac[2]];
    VM_OUIS.contains(&oui)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesized_identity_is_not_a_vm() {
        for seed in 0..500u64 {
            let id = synthesize(seed);
            assert!(!is_vm_mac(&id.mac), "seed {seed} produced a VM MAC");
            // unicast + globally administered
            assert_eq!(id.mac[0] & 0x01, 0, "must be unicast");
            assert_eq!(id.mac[0] & 0x02, 0, "must be globally administered");
        }
    }

    #[test]
    fn formats_are_valid() {
        let id = synthesize(42);
        assert_eq!(id.disk_serial.len(), 12);
        assert!(id.disk_serial.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        // UUID: 8-4-4-4-12 with v4 + variant
        let parts: Vec<&str> = id.system_uuid.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), vec![8, 4, 4, 4, 12]);
        assert!(id.system_uuid.as_bytes()[14] == b'4', "version nibble must be 4");
        let variant = id.system_uuid.split('-').nth(3).unwrap().as_bytes()[0];
        assert!(matches!(variant, b'8' | b'9' | b'a' | b'b'));
        assert_eq!(id.mac_string().len(), 17);
    }

    #[test]
    fn deterministic_by_seed_but_varies() {
        assert_eq!(synthesize(7), synthesize(7)); // reproducible
        assert_ne!(synthesize(7), synthesize(8)); // seed changes identity
    }

    #[test]
    fn detects_known_vm_macs() {
        assert!(is_vm_mac(&[0x08, 0x00, 0x27, 1, 2, 3])); // VirtualBox
        assert!(is_vm_mac(&[0x52, 0x54, 0x00, 9, 9, 9])); // QEMU
        assert!(!is_vm_mac(&[0x18, 0x03, 0x73, 1, 2, 3])); // Dell
    }
}
