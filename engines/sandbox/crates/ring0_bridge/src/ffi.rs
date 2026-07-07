//! Minimal `kernel32` FFI for talking to `\\.\MeruKmon`.
//!
//! Hand-declared so the crate stays dependency-free (the offline build feed does
//! not vendor `windows-sys`). Only the four calls the bridge needs are bound.

use crate::BridgeError;
use std::os::raw::c_void;
use std::ptr;

type HANDLE = *mut c_void;
type BOOL = i32;
type DWORD = u32;

const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: DWORD = 0x8000_0000;
const GENERIC_WRITE: DWORD = 0x4000_0000;
const OPEN_EXISTING: DWORD = 3;
const FILE_ATTRIBUTE_NORMAL: DWORD = 0x80;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *mut c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;

    fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *const c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;

    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn GetLastError() -> DWORD;
}

/// Opaque, `Copy` wrapper so callers pass it by value without moving the RAII
/// `KernelMonitor` around.
#[derive(Clone, Copy)]
pub struct Handle(HANDLE);

// The device handle is only ever used from the owning `KernelMonitor`.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

fn device_path_utf16() -> Vec<u16> {
    // L"\\\\.\\MeruKmon"
    r"\\.\MeruKmon".encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn open_device() -> Result<Handle, BridgeError> {
    let path = device_path_utf16();
    let h = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if h as isize == INVALID_HANDLE_VALUE || h.is_null() {
        let win32 = unsafe { GetLastError() };
        return Err(BridgeError::DeviceUnavailable { os_error: win32 });
    }
    Ok(Handle(h))
}

pub fn close(h: Handle) {
    if !h.0.is_null() && h.0 as isize != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(h.0);
        }
    }
}

impl Handle {
    /// IOCTL with an input buffer and no meaningful output.
    pub fn ioctl_in(&self, code: u32, input: &[u8]) -> Result<(), BridgeError> {
        let mut returned: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                code,
                if input.is_empty() {
                    ptr::null()
                } else {
                    input.as_ptr() as *const c_void
                },
                input.len() as DWORD,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let win32 = unsafe { GetLastError() };
            return Err(BridgeError::Ioctl { code, os_error: win32 });
        }
        Ok(())
    }

    /// IOCTL with both an input buffer and an output buffer of `out_size`;
    /// returns the used prefix of the output. Used for VMCALL forwarding.
    pub fn ioctl_inout(
        &self,
        code: u32,
        input: &[u8],
        out_size: usize,
    ) -> Result<Vec<u8>, BridgeError> {
        let mut out = vec![0u8; out_size];
        let mut returned: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                code,
                if input.is_empty() {
                    ptr::null()
                } else {
                    input.as_ptr() as *const c_void
                },
                input.len() as DWORD,
                out.as_mut_ptr() as *mut c_void,
                out.len() as DWORD,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let win32 = unsafe { GetLastError() };
            return Err(BridgeError::Ioctl { code, os_error: win32 });
        }
        out.truncate(returned as usize);
        Ok(out)
    }

    /// IOCTL that fills an output buffer of `out_size`; returns the used prefix.
    pub fn ioctl_out(&self, code: u32, out_size: usize) -> Result<Vec<u8>, BridgeError> {
        let mut out = vec![0u8; out_size];
        let mut returned: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                code,
                ptr::null(),
                0,
                out.as_mut_ptr() as *mut c_void,
                out.len() as DWORD,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let win32 = unsafe { GetLastError() };
            return Err(BridgeError::Ioctl { code, os_error: win32 });
        }
        out.truncate(returned as usize);
        Ok(out)
    }
}
