//! Agentless virtual-machine introspection (plan D02/D10): read guest memory and
//! reconstruct OS structures purely from ring -1, so the analysis leaves no agent
//! in the guest. This module is intentionally OS-light: it provides the guest
//! page-table walk and a Windows PEB/module-list reader built on top of it.

use crate::cpu::FrameAllocator;

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// A guest virtual-address reader over the guest's own 4-level paging, using the
/// EPT identity map to reach each guest-physical frame.
pub struct GuestMem<'a> {
    frames: &'a dyn FrameAllocator,
    cr3: u64,
}

impl<'a> GuestMem<'a> {
    pub fn new(frames: &'a dyn FrameAllocator, guest_cr3: u64) -> Self {
        GuestMem {
            frames,
            cr3: guest_cr3 & ADDR_MASK,
        }
    }

    /// Translate a guest-virtual to guest-physical address (4-level, 4-KiB pages;
    /// large pages are honoured at the PDPTE/PDE levels).
    pub fn translate(&self, gva: u64) -> Option<u64> {
        let idx = |lvl: u32| ((gva >> (12 + 9 * lvl)) & 0x1FF) as usize;
        unsafe {
            let pml4 = self.phys(self.cr3);
            let pml4e = *pml4.add(idx(3));
            if pml4e & 1 == 0 {
                return None;
            }
            let pdpt = self.phys(pml4e & ADDR_MASK);
            let pdpte = *pdpt.add(idx(2));
            if pdpte & 1 == 0 {
                return None;
            }
            if pdpte & (1 << 7) != 0 {
                return Some((pdpte & 0x000F_FFFF_C000_0000) | (gva & 0x3FFF_FFFF));
            }
            let pd = self.phys(pdpte & ADDR_MASK);
            let pde = *pd.add(idx(1));
            if pde & 1 == 0 {
                return None;
            }
            if pde & (1 << 7) != 0 {
                return Some((pde & 0x000F_FFFF_FFE0_0000) | (gva & 0x1F_FFFF));
            }
            let pt = self.phys(pde & ADDR_MASK);
            let pte = *pt.add(idx(0));
            if pte & 1 == 0 {
                return None;
            }
            Some((pte & ADDR_MASK) | (gva & 0xFFF))
        }
    }

    /// Read `u64` at a guest-virtual address.
    pub fn read_u64(&self, gva: u64) -> Option<u64> {
        let gpa = self.translate(gva)?;
        unsafe { Some(*(self.frames.phys_to_virt(gpa) as *const u64)) }
    }

    /// Read a NUL/len-terminated UTF-16 string of up to `max` chars into `out`,
    /// returning the number of code units read.
    pub fn read_utf16(&self, gva: u64, out: &mut [u16], max: usize) -> usize {
        let n = out.len().min(max);
        let mut i = 0;
        while i < n {
            let gpa = match self.translate(gva + (i as u64) * 2) {
                Some(p) => p,
                None => break,
            };
            let ch = unsafe { *(self.frames.phys_to_virt(gpa) as *const u16) };
            if ch == 0 {
                break;
            }
            out[i] = ch;
            i += 1;
        }
        i
    }

    unsafe fn phys(&self, pa: u64) -> *const u64 {
        self.frames.phys_to_virt(pa & ADDR_MASK) as *const u64
    }
}

/// One entry from the guest's `PEB_LDR_DATA` in-load-order module list.
#[derive(Clone, Copy)]
pub struct Module {
    pub base: u64,
    pub size: u64,
    /// UTF-16 base-DLL name, NUL-padded.
    pub name: [u16; 128],
    pub name_len: u16,
}

impl Default for Module {
    fn default() -> Self {
        Module {
            base: 0,
            size: 0,
            name: [0u16; 128],
            name_len: 0,
        }
    }
}

/// Walk the Windows x64 loader module list starting from `peb_gva` and fill
/// `out`, returning the number of modules recovered. Offsets are the documented
/// x64 PEB/LDR layout.
pub fn list_modules_windows(mem: &GuestMem, peb_gva: u64, out: &mut [Module]) -> usize {
    // PEB.Ldr @ +0x18 ; PEB_LDR_DATA.InLoadOrderModuleList @ +0x10
    let ldr = match mem.read_u64(peb_gva + 0x18) {
        Some(v) => v,
        None => return 0,
    };
    let list_head = ldr + 0x10;
    let mut cur = match mem.read_u64(list_head) {
        Some(v) => v,
        None => return 0,
    };

    let mut n = 0;
    while n < out.len() && cur != 0 && cur != list_head {
        // LDR_DATA_TABLE_ENTRY: DllBase @ +0x30, SizeOfImage @ +0x40,
        // BaseDllName (UNICODE_STRING) @ +0x58 (Length u16 @ +0, Buffer ptr @ +8).
        let entry = cur - 0x10; // list links are at +0x10 into the entry
        let base = mem.read_u64(entry + 0x30).unwrap_or(0);
        let size = mem.read_u64(entry + 0x40).unwrap_or(0);
        let name_ptr = mem.read_u64(entry + 0x60).unwrap_or(0);
        let mut m = Module {
            base,
            size,
            ..Default::default()
        };
        if name_ptr != 0 {
            m.name_len = mem.read_utf16(name_ptr, &mut m.name, 127) as u16;
        }
        out[n] = m;
        n += 1;

        cur = match mem.read_u64(cur) {
            Some(v) => v,
            None => break,
        };
    }
    n
}
