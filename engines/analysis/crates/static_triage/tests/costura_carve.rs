//! End-to-end proof that Recursive Provenance Unwrapping recovers a
//! DEFLATE-compressed embedded assembly from the .NET managed-resources
//! directory, exactly as a standard Costura/Fody bundle stores it.
//!
//! We hand-build a minimal-but-valid PE32 .NET image whose COR20 resources
//! directory contains `[u32 len][raw-deflate(inner PE)]`, then assert that
//! `triage_bytes` unwraps it into a child node and `carve_payloads` returns the
//! recovered inner PE bytes.

use flate2::{write::DeflateEncoder, Compression};
use std::io::Write;

const PE_OFF: usize = 0x80;
const OPT: usize = PE_OFF + 4 + 20;
const OPT_SIZE: usize = 0xE0;
const DD_BASE: usize = OPT + 0x60; // PE32 data directories
const SEC_TABLE: usize = OPT + OPT_SIZE;
const SEC_VA: u32 = 0x2000;
const SEC_RAW_PTR: u32 = 0x200;
const COR20_RVA: u32 = 0x2000; // == SEC_VA -> file offset 0x200
const RES_RVA: u32 = 0x2100; // -> file offset 0x300

fn w16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn build_costura_pe(inner: &[u8]) -> Vec<u8> {
    let mut compressed = Vec::new();
    {
        let mut enc = DeflateEncoder::new(&mut compressed, Compression::default());
        enc.write_all(inner).unwrap();
        enc.finish().unwrap();
    }

    let mut buf = vec![0u8; 0x4000];
    // DOS header.
    buf[0..2].copy_from_slice(b"MZ");
    w32(&mut buf, 0x3c, PE_OFF as u32);
    // PE signature + COFF header.
    buf[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");
    w16(&mut buf, PE_OFF + 4, 0x14c); // machine i386
    w16(&mut buf, PE_OFF + 6, 1); // number of sections
    w16(&mut buf, PE_OFF + 20, OPT_SIZE as u16); // size of optional header
    w16(&mut buf, PE_OFF + 22, 0x2102); // characteristics (dll|executable)
    // Optional header (PE32).
    w16(&mut buf, OPT, 0x10b); // magic
    // Data directory 14 (CLR/COR20).
    w32(&mut buf, DD_BASE + 14 * 8, COR20_RVA);
    w32(&mut buf, DD_BASE + 14 * 8 + 4, 0x48);
    // Section table: one ".text" section covering COR20 + resources.
    buf[SEC_TABLE..SEC_TABLE + 5].copy_from_slice(b".text");
    w32(&mut buf, SEC_TABLE + 8, 0x2000); // virtual size
    w32(&mut buf, SEC_TABLE + 12, SEC_VA); // virtual address
    w32(&mut buf, SEC_TABLE + 16, 0x2000); // raw size
    w32(&mut buf, SEC_TABLE + 20, SEC_RAW_PTR); // raw pointer
    // COR20 header at file offset 0x200: resources RVA/size at +24/+28.
    let cor = SEC_RAW_PTR as usize;
    let res_len = 4 + compressed.len();
    w32(&mut buf, cor + 24, RES_RVA);
    w32(&mut buf, cor + 28, res_len as u32);
    // Resources blob at file offset 0x300: [u32 len][deflate stream].
    let res = 0x300usize;
    w32(&mut buf, res, compressed.len() as u32);
    buf[res + 4..res + 4 + compressed.len()].copy_from_slice(&compressed);
    buf
}

#[test]
fn unwraps_and_carves_embedded_costura_assembly() {
    let inner = b"MZ\x90\x00this is a fake embedded managed dependency body \
                  that is long enough to compress and validate carving works";
    let image = build_costura_pe(inner);

    // PE parse must expose the resources directory.
    let pe = static_triage::pe::parse(&image).expect("valid PE");
    assert!(pe.is_dotnet, "image should be recognised as managed");
    assert!(pe.dotnet_resources.is_some(), "resources directory must be exposed");

    // carve_payloads recovers the exact inner PE bytes.
    let carved = static_triage::carve_payloads(&image);
    assert_eq!(carved.len(), 1, "expected exactly one embedded payload");
    assert!(carved[0].compressed, "payload was deflate-compressed");
    assert_eq!(carved[0].data, inner, "recovered bytes must match original");

    // Recursive provenance tree exposes the child node.
    let report = static_triage::triage_bytes("fake.exe", &image);
    assert_eq!(report.embedded.len(), 1, "unwrap tree must have one child");
    assert_eq!(report.node_count(), 2);
    assert!(report.embedded[0].origin.contains("deflate"));
}
