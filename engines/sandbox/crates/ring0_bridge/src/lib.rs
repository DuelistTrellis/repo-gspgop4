//! User-mode client for the `MeruKmon` ring-0 driver.
//!
//! **Cross-platform**: on Windows talks to `\\.\MeruKmon` via DeviceIoControl;
//! on Linux talks to `/dev/meru_kmon` via ioctl(2). The IOCTL wire protocol is
//! identical — same struct layouts, same command semantics.
//!
//! When the driver is not installed (the common case on a dev/CI box, and on
//! this VM), [`KernelMonitor::open`] returns [`BridgeError::DeviceUnavailable`]
//! and the `KernelMonitor` sandbox provider reports `available=false` — exactly
//! like the Windows Sandbox / Sandboxie providers self-detect.

use serde::{Deserialize, Serialize};

pub mod ioctl;
pub mod smm_bridge;
mod events;

#[cfg(windows)]
mod ffi;
#[cfg(target_os = "linux")]
mod linux_ffi;

pub use events::{EventKind, MonitorEvent, PullResult};
pub use ioctl::Policy;

/// Errors surfaced by the bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeError {
    /// Device could not be opened (driver not installed / not loaded).
    DeviceUnavailable {
        /// Platform error code (win32 on Windows, errno on Linux).
        os_error: u32,
    },
    /// An ioctl call failed.
    Ioctl {
        code: u32,
        /// Platform error code (win32 on Windows, errno on Linux).
        os_error: u32,
    },
    /// The kernel returned a buffer we could not interpret.
    Malformed(String),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeError::DeviceUnavailable { os_error } => {
                write!(f, "MeruKmon device unavailable (os_error={os_error})")
            }
            BridgeError::Ioctl { code, os_error } => {
                write!(f, "ioctl 0x{code:x} failed (os_error={os_error})")
            }
            BridgeError::Malformed(m) => write!(f, "malformed kernel buffer: {m}"),
        }
    }
}

impl std::error::Error for BridgeError {}

/// What to monitor when starting a session.
#[derive(Debug, Clone)]
pub enum Target {
    /// An already-running process, by pid.
    Pid(u32),
    /// A yet-to-launch image, matched by file-name suffix of the NT image path.
    ImageName(String),
}

/// A live handle to the ring-0 monitor.
pub struct KernelMonitor {
    #[cfg(windows)]
    handle: ffi::Handle,
    #[cfg(target_os = "linux")]
    handle: linux_ffi::Handle,
}

impl KernelMonitor {
    /// Open the kernel device. Returns [`BridgeError::DeviceUnavailable`] if
    /// the driver is not present — callers use this for availability detection.
    ///
    /// - Windows: opens `\\.\MeruKmon`
    /// - Linux: opens `/dev/meru_kmon`
    pub fn open() -> Result<Self, BridgeError> {
        #[cfg(windows)]
        let handle = ffi::open_device()?;
        #[cfg(target_os = "linux")]
        let handle = linux_ffi::open_device()?;
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err(BridgeError::DeviceUnavailable { os_error: 0 });
        Ok(Self { handle })
    }

    /// True if the driver device can be opened right now (cheap probe).
    pub fn available() -> bool {
        #[cfg(windows)]
        {
            match ffi::open_device() {
                Ok(h) => {
                    ffi::close(h);
                    true
                }
                Err(_) => false,
            }
        }
        #[cfg(target_os = "linux")]
        {
            match linux_ffi::open_device() {
                Ok(h) => {
                    linux_ffi::close_handle(h);
                    true
                }
                Err(_) => false,
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            false
        }
    }

    /// Begin a monitoring session (IOCTL_MERU_START).
    pub fn start(&self, target: &Target, policy: Policy) -> Result<(), BridgeError> {
        let req = ioctl::encode_start(target, policy);
        self.handle.ioctl_in(ioctl::IOCTL_MERU_START, &req)?;
        Ok(())
    }

    /// Stop the current session (IOCTL_MERU_STOP).
    pub fn stop(&self) -> Result<(), BridgeError> {
        self.handle.ioctl_in(ioctl::IOCTL_MERU_STOP, &[])?;
        Ok(())
    }

    /// Update the policy bitmask (IOCTL_MERU_SET_POLICY).
    pub fn set_policy(&self, policy: Policy) -> Result<(), BridgeError> {
        self.handle
            .ioctl_in(ioctl::IOCTL_MERU_SET_POLICY, &policy.bits().to_le_bytes())?;
        Ok(())
    }

    /// Protect (or release) the analyzer pid (IOCTL_MERU_PROTECT_PROC).
    pub fn protect(&self, pid: u32, enable: bool) -> Result<(), BridgeError> {
        let req = ioctl::encode_protect(pid, enable);
        self.handle
            .ioctl_in(ioctl::IOCTL_MERU_PROTECT_PROC, &req)?;
        Ok(())
    }

    /// Drain pending events (IOCTL_MERU_PULL_EVENTS). `max` bounds how many
    /// records the output buffer can hold.
    pub fn pull_events(&self, max: usize) -> Result<PullResult, BridgeError> {
        let out = self
            .handle
            .ioctl_out(ioctl::IOCTL_MERU_PULL_EVENTS, ioctl::pull_buffer_size(max))?;
        events::parse_pull(&out)
    }

    /// Forward a VMCALL to the ring -1 VMM through the driver
    /// (IOCTL_MERU_VMCALL). Returns `(status, payload)` from the VMM.
    pub fn vmcall(&self, cmd: u32, arg1: u64, arg2: u64) -> Result<(u32, u64), BridgeError> {
        let req = ioctl::encode_vmcall(cmd, arg1, arg2);
        let out = self
            .handle
            .ioctl_inout(ioctl::IOCTL_MERU_VMCALL, &req, ioctl::VMCALL_REPLY_SIZE)?;
        ioctl::decode_vmcall_reply(&out)
            .ok_or_else(|| BridgeError::Malformed("short VMCALL reply".into()))
    }

    /// Read back the page bytes parked in the driver's shared dump frame by the
    /// most recent [`vmcall_cmd::DUMP_PAGE`] (IOCTL_MERU_READ_DUMP). Returns the
    /// guest-physical address the page was dumped from and its raw bytes.
    pub fn read_dump_page(&self) -> Result<DumpedPage, BridgeError> {
        let out = self
            .handle
            .ioctl_out(ioctl::IOCTL_MERU_READ_DUMP, ioctl::DUMP_REPLY_SIZE)?;
        ioctl::decode_dump_reply(&out)
            .map(|(gpa, bytes)| DumpedPage { gpa, bytes })
            .ok_or_else(|| BridgeError::Malformed("short DUMP reply".into()))
    }

    /// Query the VMM's CPU capabilities via VMCALL.
    /// Returns a bitmask: bit0=PT, bit1=VMFUNC, bit2=#VE, bit3=BTS, bit4=SGX.
    pub fn query_caps(&self) -> Result<u64, BridgeError> {
        let (status, payload) = self.vmcall(vmcall_cmd::QUERY_CAPS, 0, 0)?;
        if status != vmcall_cmd::STATUS_OK {
            return Err(BridgeError::Malformed(format!(
                "QUERY_CAPS returned status {status}"
            )));
        }
        Ok(payload)
    }

    /// Start branch tracing. On CPUs with Intel PT, uses PT; otherwise falls
    /// back to BTS if available. Returns true if tracing started.
    pub fn start_trace(&self, topa_pa: u64) -> Result<bool, BridgeError> {
        let (status, _) = self.vmcall(vmcall_cmd::IPT_START, topa_pa, 0)?;
        Ok(status == vmcall_cmd::STATUS_OK)
    }

    /// Stop branch tracing. Returns bytes/records captured.
    pub fn stop_trace(&self) -> Result<u64, BridgeError> {
        let (_, payload) = self.vmcall(vmcall_cmd::IPT_STOP, 0, 0)?;
        Ok(payload)
    }
}

/// One guest page lifted from the VMM's shared dump frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpedPage {
    /// Guest-physical address the page was dumped from.
    pub gpa: u64,
    /// The page bytes (up to one 4 KiB page).
    pub bytes: Vec<u8>,
}

/// VMCALL command IDs, mirror of `ring_minus1::vmcall::Cmd` (D33). Kept here so
/// ring-3 callers do not need to depend on the `no_std` VMM crate.
pub mod vmcall_cmd {
    /// Liveness probe: VMM replies with [`PING_MAGIC`] in the payload.
    pub const PING: u32 = 0x0001;
    /// Magic cookie the VMM echoes back for [`PING`].
    pub const PING_MAGIC: u64 = 0x4D65_7255_5F56_4D4D; // "MerU_VMM"

    // ── Full analysis-flow surface (numeric values mirror
    //    `ring_minus1::vmcall::VmCall::to_u64`, the VMM side of the wire). ──
    /// Dump one guest-physical page into the shared output frame.
    pub const DUMP_PAGE: u32 = 0x0001;
    /// Install an EPT stealth hook (split-view) on a guest-physical page.
    pub const SET_EPT_HOOK: u32 = 0x0002;
    /// Switch the active EPTP view (altp2m).
    pub const SWITCH_EPTP: u32 = 0x0003;
    /// Start Intel-PT tracing into the supplied ToPA.
    pub const IPT_START: u32 = 0x0004;
    /// Stop Intel-PT tracing; payload = bytes captured.
    pub const IPT_STOP: u32 = 0x0005;
    /// Read the guest GPR block.
    pub const GET_REGS: u32 = 0x0006;
    /// Enumerate loaded guest modules via VMI; payload = module count.
    pub const LIST_MODULES: u32 = 0x0007;
    /// Save a guest snapshot to a numbered slot.
    pub const SNAPSHOT_SAVE: u32 = 0x0008;
    /// Restore a guest snapshot from a numbered slot.
    pub const SNAPSHOT_RESTORE: u32 = 0x0009;
    /// Query CPU capabilities: payload = bitmask of supported features.
    pub const QUERY_CAPS: u32 = 0x000A;
    /// Start BTS tracing (fallback when PT unavailable).
    pub const BTS_START: u32 = 0x000B;
    /// Stop BTS tracing.
    pub const BTS_STOP: u32 = 0x000C;
    /// Request graceful VMM unload (returns to the anchor).
    pub const UNLOAD: u32 = 0x00FF;

    /// VMM status codes returned in the reply `status` word.
    pub const STATUS_OK: u32 = 0;
    /// Feature not supported on current CPU.
    pub const STATUS_UNSUPPORTED: u32 = 0xFFFF_0001;
}

impl Drop for KernelMonitor {
    fn drop(&mut self) {
        #[cfg(windows)]
        ffi::close(self.handle);
        #[cfg(target_os = "linux")]
        linux_ffi::close_handle(self.handle);
    }
}
