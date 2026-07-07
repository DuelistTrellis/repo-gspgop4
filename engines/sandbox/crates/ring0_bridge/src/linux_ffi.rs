//! Linux FFI for talking to `/dev/meru_kmon`.
//!
//! The Linux kernel module exposes the same IOCTL surface as the Windows driver,
//! using `unlocked_ioctl` on a miscdevice. The ioctl numbers are encoded with
//! the same `MERU_DEVICE_TYPE` magic so the wire protocol is identical.

use crate::BridgeError;
use std::os::unix::io::RawFd;

// libc-style constants (avoid pulling in the full `libc` crate).
const O_RDWR: i32 = 2;

extern "C" {
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// Device path for the MeruKmon Linux kernel module.
const DEVICE_PATH: &[u8] = b"/dev/meru_kmon\0";

/// Opaque handle wrapping a file descriptor.
#[derive(Clone, Copy)]
pub struct Handle(RawFd);

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

pub fn open_device() -> Result<Handle, BridgeError> {
    let fd = unsafe { open(DEVICE_PATH.as_ptr(), O_RDWR) };
    if fd < 0 {
        return Err(BridgeError::DeviceUnavailable {
            os_error: errno() as u32,
        });
    }
    Ok(Handle(fd))
}

pub fn close_handle(h: Handle) {
    if h.0 >= 0 {
        unsafe {
            close(h.0);
        }
    }
}

/// Get errno from thread-local (glibc __errno_location).
fn errno() -> i32 {
    extern "C" {
        fn __errno_location() -> *mut i32;
    }
    unsafe { *__errno_location() }
}

/// Encode a Linux ioctl number using the same scheme as the kernel's _IOWR macro.
/// We use _IOWR (read+write) for all ioctls for simplicity; the direction bits
/// don't affect the MeruKmon module which uses unlocked_ioctl.
fn linux_ioctl_nr(function: u32) -> u64 {
    // _IOC(dir, type, nr, size) — we encode with dir=3 (RW), size=0 (we pass a pointer).
    let dir: u64 = 3; // _IOC_READ | _IOC_WRITE
    let typ: u64 = crate::ioctl::MERU_DEVICE_TYPE as u64;
    let nr: u64 = function as u64;
    // Linux _IOC: dir<<30 | size<<16 | type<<8 | nr
    (dir << 30) | (0u64 << 16) | (typ << 8) | nr
}

/// An ioctl argument structure passed to the kernel: pointer + length for both
/// input and output buffers.
#[repr(C)]
struct IoctlArgs {
    in_ptr: u64,
    in_len: u32,
    out_ptr: u64,
    out_len: u32,
    out_returned: u32,
}

impl Handle {
    /// IOCTL with an input buffer and no meaningful output.
    pub fn ioctl_in(&self, code: u32, input: &[u8]) -> Result<(), BridgeError> {
        let mut args = IoctlArgs {
            in_ptr: if input.is_empty() {
                0
            } else {
                input.as_ptr() as u64
            },
            in_len: input.len() as u32,
            out_ptr: 0,
            out_len: 0,
            out_returned: 0,
        };
        let nr = linux_ioctl_nr(ioctl_function(code));
        let ret = unsafe { ioctl(self.0, nr, &mut args as *mut IoctlArgs) };
        if ret < 0 {
            return Err(BridgeError::Ioctl {
                code,
                os_error: errno() as u32,
            });
        }
        Ok(())
    }

    /// IOCTL with both input and output buffers.
    pub fn ioctl_inout(
        &self,
        code: u32,
        input: &[u8],
        out_size: usize,
    ) -> Result<Vec<u8>, BridgeError> {
        let mut out = vec![0u8; out_size];
        let mut args = IoctlArgs {
            in_ptr: if input.is_empty() {
                0
            } else {
                input.as_ptr() as u64
            },
            in_len: input.len() as u32,
            out_ptr: out.as_mut_ptr() as u64,
            out_len: out_size as u32,
            out_returned: 0,
        };
        let nr = linux_ioctl_nr(ioctl_function(code));
        let ret = unsafe { ioctl(self.0, nr, &mut args as *mut IoctlArgs) };
        if ret < 0 {
            return Err(BridgeError::Ioctl {
                code,
                os_error: errno() as u32,
            });
        }
        out.truncate(args.out_returned as usize);
        Ok(out)
    }

    /// IOCTL that fills an output buffer.
    pub fn ioctl_out(&self, code: u32, out_size: usize) -> Result<Vec<u8>, BridgeError> {
        let mut out = vec![0u8; out_size];
        let mut args = IoctlArgs {
            in_ptr: 0,
            in_len: 0,
            out_ptr: out.as_mut_ptr() as u64,
            out_len: out_size as u32,
            out_returned: 0,
        };
        let nr = linux_ioctl_nr(ioctl_function(code));
        let ret = unsafe { ioctl(self.0, nr, &mut args as *mut IoctlArgs) };
        if ret < 0 {
            return Err(BridgeError::Ioctl {
                code,
                os_error: errno() as u32,
            });
        }
        out.truncate(args.out_returned as usize);
        Ok(out)
    }
}

/// Extract the function number from a Windows CTL_CODE-encoded IOCTL code.
/// CTL_CODE layout: DeviceType[31:16] Access[15:14] Function[13:2] Method[1:0]
fn ioctl_function(win_code: u32) -> u32 {
    (win_code >> 2) & 0xFFF
}
