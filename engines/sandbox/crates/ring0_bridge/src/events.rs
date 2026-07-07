//! Decoding of the `IOCTL_MERU_PULL_EVENTS` output buffer into typed events.

use crate::ioctl::{EVENT_SIZE, PATH_CCH, PULL_HEADER_SIZE};
use crate::BridgeError;
use serde::{Deserialize, Serialize};

/// Mirrors `MERU_EVENT_KIND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    ProcessCreate,
    ProcessExit,
    ThreadCreate,
    ThreadExit,
    ImageLoad,
    FileOp,
    RegistryOp,
    ProtectDenied,
    Unknown(u32),
}

impl EventKind {
    fn from_u32(v: u32) -> Self {
        match v {
            1 => EventKind::ProcessCreate,
            2 => EventKind::ProcessExit,
            3 => EventKind::ThreadCreate,
            4 => EventKind::ThreadExit,
            5 => EventKind::ImageLoad,
            6 => EventKind::FileOp,
            7 => EventKind::RegistryOp,
            8 => EventKind::ProtectDenied,
            other => EventKind::Unknown(other),
        }
    }
}

/// One decoded monitor event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorEvent {
    pub kind: EventKind,
    pub pid: u32,
    pub parent_pid: u32,
    pub tid: u32,
    pub timestamp: u64,
    pub extra: u64,
    pub path: String,
}

/// Result of a drain: the events plus how many the kernel dropped (ring
/// overflow) since the previous pull.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullResult {
    pub events: Vec<MonitorEvent>,
    pub dropped: u32,
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_le(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// Parse a raw PULL_EVENTS output buffer. Field offsets follow the packed
/// `MERU_EVENT` layout in `meru_ioctl.h`.
pub fn parse_pull(buf: &[u8]) -> Result<PullResult, BridgeError> {
    if buf.len() < PULL_HEADER_SIZE {
        return Err(BridgeError::Malformed(format!(
            "buffer {} < header {}",
            buf.len(),
            PULL_HEADER_SIZE
        )));
    }
    let count = u32_le(buf, 0) as usize;
    let dropped = u32_le(buf, 4);

    let need = PULL_HEADER_SIZE + count * EVENT_SIZE;
    if buf.len() < need {
        return Err(BridgeError::Malformed(format!(
            "buffer {} < {} for {} events",
            buf.len(),
            need,
            count
        )));
    }

    let mut events = Vec::with_capacity(count);
    for i in 0..count {
        let base = PULL_HEADER_SIZE + i * EVENT_SIZE;
        let e = &buf[base..base + EVENT_SIZE];
        // offsets: kind(0) pid(4) parent(8) tid(12) ts(16) extra(24) cch(32) path(34)
        let kind = EventKind::from_u32(u32_le(e, 0));
        let pid = u32_le(e, 4);
        let parent_pid = u32_le(e, 8);
        let tid = u32_le(e, 12);
        let timestamp = u64_le(e, 16);
        let extra = u64_le(e, 24);
        let mut cch = u16_le(e, 32) as usize;
        if cch > PATH_CCH {
            cch = PATH_CCH;
        }
        let mut units = Vec::with_capacity(cch);
        for j in 0..cch {
            units.push(u16_le(e, 34 + j * 2));
        }
        let path = String::from_utf16_lossy(&units);
        events.push(MonitorEvent {
            kind,
            pid,
            parent_pid,
            tid,
            timestamp,
            extra,
            path,
        });
    }

    Ok(PullResult { events, dropped })
}

/// Build a synthetic PULL buffer (used by unit tests and by callers that want to
/// round-trip the wire format without a live driver).
#[cfg(test)]
pub fn encode_pull(events: &[MonitorEvent], dropped: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(crate::ioctl::pull_buffer_size(events.len()));
    buf.extend_from_slice(&(events.len() as u32).to_le_bytes());
    buf.extend_from_slice(&dropped.to_le_bytes());
    for ev in events {
        let mut rec = vec![0u8; EVENT_SIZE];
        let kind_u = match ev.kind {
            EventKind::ProcessCreate => 1,
            EventKind::ProcessExit => 2,
            EventKind::ThreadCreate => 3,
            EventKind::ThreadExit => 4,
            EventKind::ImageLoad => 5,
            EventKind::FileOp => 6,
            EventKind::RegistryOp => 7,
            EventKind::ProtectDenied => 8,
            EventKind::Unknown(v) => v,
        };
        rec[0..4].copy_from_slice(&kind_u.to_le_bytes());
        rec[4..8].copy_from_slice(&ev.pid.to_le_bytes());
        rec[8..12].copy_from_slice(&ev.parent_pid.to_le_bytes());
        rec[12..16].copy_from_slice(&ev.tid.to_le_bytes());
        rec[16..24].copy_from_slice(&ev.timestamp.to_le_bytes());
        rec[24..32].copy_from_slice(&ev.extra.to_le_bytes());
        let units: Vec<u16> = ev.path.encode_utf16().take(PATH_CCH).collect();
        rec[32..34].copy_from_slice(&(units.len() as u16).to_le_bytes());
        for (j, u) in units.iter().enumerate() {
            rec[34 + j * 2..34 + j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&rec);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_events_and_dropped() {
        let evs = vec![
            MonitorEvent {
                kind: EventKind::ProcessCreate,
                pid: 4321,
                parent_pid: 1000,
                tid: 0,
                timestamp: 0x1_2345_6789,
                extra: 0,
                path: r"\Device\HarddiskVolume3\Windows\notepad.exe".into(),
            },
            MonitorEvent {
                kind: EventKind::ImageLoad,
                pid: 4321,
                parent_pid: 0,
                tid: 0,
                timestamp: 42,
                extra: 0x7fff_0000,
                path: r"\Windows\System32\ntdll.dll".into(),
            },
        ];
        let buf = encode_pull(&evs, 7);
        let out = parse_pull(&buf).unwrap();
        assert_eq!(out.dropped, 7);
        assert_eq!(out.events, evs);
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(matches!(
            parse_pull(&[0u8; 2]),
            Err(BridgeError::Malformed(_))
        ));
    }

    #[test]
    fn empty_pull_is_ok() {
        let buf = encode_pull(&[], 0);
        let out = parse_pull(&buf).unwrap();
        assert!(out.events.is_empty());
        assert_eq!(out.dropped, 0);
    }
}
