//! Byte-for-byte mirror of `native/ring0_driver/src/meru_ioctl.h`.
//!
//! The wire structs are `#pragma pack(1)` on the C side, so we serialize by hand
//! (little-endian) rather than casting `#[repr(C, packed)]` structs — taking a
//! reference to a packed field is undefined behaviour in Rust.

/// A dependency-free stand-in for the `bitflags` crate (kept tiny; the offline
/// build feed does not vendor `bitflags`). Defined before first use.
macro_rules! bitflags_lite {
    (
        $(#[$meta:meta])*
        pub struct $name:ident: $ty:ty {
            $(const $flag:ident = $value:expr;)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name($ty);
        impl $name {
            $(pub const $flag: $name = $name($value);)*
            #[inline] pub const fn bits(self) -> $ty { self.0 }
            #[inline] pub const fn from_bits_truncate(b: $ty) -> Self { $name(b) }
            #[inline] pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }
        }
        impl core::ops::BitOr for $name {
            type Output = $name;
            #[inline] fn bitor(self, rhs: Self) -> Self { $name(self.0 | rhs.0) }
        }
    };
}

pub const MERU_DEVICE_TYPE: u32 = 0x8123;
const METHOD_BUFFERED: u32 = 0;
const FILE_ANY_ACCESS: u32 = 0;

/// Same expansion as the WDK `CTL_CODE` macro.
const fn ctl_code(function: u32) -> u32 {
    (MERU_DEVICE_TYPE << 16) | (FILE_ANY_ACCESS << 14) | (function << 2) | METHOD_BUFFERED
}

pub const IOCTL_MERU_START: u32 = ctl_code(0x800);
pub const IOCTL_MERU_STOP: u32 = ctl_code(0x801);
pub const IOCTL_MERU_PULL_EVENTS: u32 = ctl_code(0x802);
pub const IOCTL_MERU_SET_POLICY: u32 = ctl_code(0x803);
pub const IOCTL_MERU_PROTECT_PROC: u32 = ctl_code(0x804);
/// Forward a VMCALL to the ring -1 VMM (D33). Input: cmd(4) arg1(8) arg2(8).
/// Output: status(4) payload(8).
pub const IOCTL_MERU_VMCALL: u32 = ctl_code(0x805);
/// Read back the shared dump frame filled by the most recent `DUMP_PAGE`
/// VMCALL. Output: gpa(8) len(4) bytes[len]. No input.
pub const IOCTL_MERU_READ_DUMP: u32 = ctl_code(0x806);

/// MERU_VMCALL_REQUEST: cmd(4) arg1(8) arg2(8).
pub const VMCALL_REQUEST_SIZE: usize = 4 + 8 + 8;
/// MERU_VMCALL_REPLY: status(4) payload(8).
pub const VMCALL_REPLY_SIZE: usize = 4 + 8;

/// A guest page is 4 KiB; the driver's shared dump frame is exactly one page.
pub const PAGE_SIZE: usize = 4096;
/// MERU_DUMP_REPLY header: gpa(8) len(4), followed by `len` page bytes.
pub const DUMP_HEADER_SIZE: usize = 8 + 4;
/// Output-buffer size for `read_dump_page`: header + one full page.
pub const DUMP_REPLY_SIZE: usize = DUMP_HEADER_SIZE + PAGE_SIZE;

/// Serialize a `MERU_DUMP_REPLY`: gpa(8, LE) len(4, LE) then the page bytes
/// (clamped to one page). This mirrors what the kernel driver's
/// `MeruDoReadDump` emits; the host only ever *decodes* real replies, so it is
/// exercised by the round-trip tests and kept here as the canonical encoder.
#[allow(dead_code)]
pub fn encode_dump_reply(gpa: u64, page: &[u8]) -> Vec<u8> {
    let len = page.len().min(PAGE_SIZE);
    let mut buf = vec![0u8; DUMP_HEADER_SIZE + len];
    buf[0..8].copy_from_slice(&gpa.to_le_bytes());
    buf[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    buf[DUMP_HEADER_SIZE..].copy_from_slice(&page[..len]);
    buf
}

/// Parse a `MERU_DUMP_REPLY` into `(gpa, page_bytes)`. Rejects a header that
/// claims more bytes than the buffer actually carries.
pub fn decode_dump_reply(buf: &[u8]) -> Option<(u64, Vec<u8>)> {
    if buf.len() < DUMP_HEADER_SIZE {
        return None;
    }
    let gpa = u64::from_le_bytes(buf[0..8].try_into().ok()?);
    let len = u32::from_le_bytes(buf[8..12].try_into().ok()?) as usize;
    if len > PAGE_SIZE || DUMP_HEADER_SIZE + len > buf.len() {
        return None;
    }
    Some((gpa, buf[DUMP_HEADER_SIZE..DUMP_HEADER_SIZE + len].to_vec()))
}

/// Serialize an `IOCTL_MERU_VMCALL` input buffer (packed, little-endian).
pub fn encode_vmcall(cmd: u32, arg1: u64, arg2: u64) -> Vec<u8> {
    let mut buf = vec![0u8; VMCALL_REQUEST_SIZE];
    buf[0..4].copy_from_slice(&cmd.to_le_bytes());
    buf[4..12].copy_from_slice(&arg1.to_le_bytes());
    buf[12..20].copy_from_slice(&arg2.to_le_bytes());
    buf
}

/// Parse an `IOCTL_MERU_VMCALL` reply buffer into `(status, payload)`.
pub fn decode_vmcall_reply(buf: &[u8]) -> Option<(u32, u64)> {
    if buf.len() < VMCALL_REPLY_SIZE {
        return None;
    }
    let status = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    let payload = u64::from_le_bytes(buf[4..12].try_into().ok()?);
    Some((status, payload))
}

pub const PATH_CCH: usize = 260;

bitflags_lite! {
    /// `MERU_POL_*` bitmask.
    pub struct Policy: u32 {
        const PROCESS  = 0x0000_0001;
        const THREAD   = 0x0000_0002;
        const IMAGE    = 0x0000_0004;
        const FILE     = 0x0000_0008;
        const REGISTRY = 0x0000_0010;
        const PROTECT  = 0x0000_0020;
        const ISOLATE  = 0x0000_0040;
    }
}

impl Policy {
    /// The default telemetry set used by the `KernelMonitor` provider.
    pub fn default_trace() -> Self {
        Policy::PROCESS | Policy::THREAD | Policy::IMAGE | Policy::FILE
    }
}

/// MERU_START_REQUEST: target_pid(4) policy(4) image_path_cch(2) image_path[260]u16.
pub const START_REQUEST_SIZE: usize = 4 + 4 + 2 + PATH_CCH * 2;

/// Serialize an `IOCTL_MERU_START` input buffer (packed, little-endian).
pub fn encode_start(target: &crate::Target, policy: Policy) -> Vec<u8> {
    let mut buf = vec![0u8; START_REQUEST_SIZE];
    match target {
        crate::Target::Pid(pid) => buf[0..4].copy_from_slice(&pid.to_le_bytes()),
        crate::Target::ImageName(_) => {}
    }
    buf[4..8].copy_from_slice(&policy.bits().to_le_bytes());
    if let crate::Target::ImageName(name) = target {
        let units: Vec<u16> = name.encode_utf16().take(PATH_CCH).collect();
        buf[8..10].copy_from_slice(&(units.len() as u16).to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            buf[10 + i * 2..12 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    buf
}

/// MERU_PROTECT_REQUEST: pid(4) enable(4).
pub fn encode_protect(pid: u32, enable: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 8];
    buf[0..4].copy_from_slice(&pid.to_le_bytes());
    buf[4..8].copy_from_slice(&(enable as u32).to_le_bytes());
    buf
}

/// MERU_EVENT packed size: kind(4) pid(4) parent(4) tid(4) ts(8) extra(8)
/// path_cch(2) path[260]u16.
pub const EVENT_SIZE: usize = 4 + 4 + 4 + 4 + 8 + 8 + 2 + PATH_CCH * 2;

/// MERU_PULL_HEADER: count(4) dropped(4).
pub const PULL_HEADER_SIZE: usize = 8;

/// Output-buffer size for `pull_events(max)`.
pub fn pull_buffer_size(max: usize) -> usize {
    PULL_HEADER_SIZE + max.max(1) * EVENT_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_reply_round_trips() {
        let page: Vec<u8> = (0..256u32).map(|i| (i * 7) as u8).collect();
        let buf = encode_dump_reply(0xdead_0000, &page);
        let (gpa, bytes) = decode_dump_reply(&buf).expect("decode");
        assert_eq!(gpa, 0xdead_0000);
        assert_eq!(bytes, page);
    }

    #[test]
    fn dump_reply_clamps_to_one_page() {
        let big = vec![0xABu8; PAGE_SIZE * 2];
        let buf = encode_dump_reply(0x1000, &big);
        let (_, bytes) = decode_dump_reply(&buf).expect("decode");
        assert_eq!(bytes.len(), PAGE_SIZE);
    }

    #[test]
    fn dump_reply_rejects_short_and_lying_headers() {
        // Too short for even the header.
        assert!(decode_dump_reply(&[0u8; 4]).is_none());
        // Header claims 100 bytes but none follow.
        let mut buf = vec![0u8; DUMP_HEADER_SIZE];
        buf[8..12].copy_from_slice(&100u32.to_le_bytes());
        assert!(decode_dump_reply(&buf).is_none());
    }
}
