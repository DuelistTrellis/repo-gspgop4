//! Extended Page Tables: an identity map of guest-physical → host-physical built
//! from frames handed out by the ring-0 anchor, plus the exec-hook primitive the
//! altp2m split-view relies on.
//!
//! The default map uses 1-GiB PDPTE huge pages so the whole address space fits in
//! two frames (one PML4 + one PDPT). When a hook needs 4-KiB granularity for one
//! region, [`Ept::split_1g`]/[`split_2m`] demote the covering entry on demand.

use crate::cpu::{FrameAllocator, VmmError};

/// EPT entry permission/attribute bits (SDM 28.2.2).
pub mod bits {
    pub const READ: u64 = 1 << 0;
    pub const WRITE: u64 = 1 << 1;
    pub const EXEC: u64 = 1 << 2;
    /// Memory type shift (bits 5:3); 6 = write-back.
    pub const MEMTYPE_WB: u64 = 6 << 3;
    /// "Large page" bit in PDPTE (1 GiB) and PDE (2 MiB).
    pub const LARGE: u64 = 1 << 7;
}

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// The nested page-table root plus its config bits, ready for `EPT_POINTER`.
pub struct Ept {
    pml4_pa: u64,
    /// EPTP value = pml4_pa | memtype(WB) | walk-length(4)-1<<3 | ...
    eptp: u64,
}

impl Ept {
    /// Build an identity-mapped EPT covering `gib` GiB of guest-physical space.
    pub fn identity(frames: &mut dyn FrameAllocator, gib: u64) -> Result<Self, VmmError> {
        let pml4_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;
        let pdpt_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;

        unsafe {
            let pml4 = frames.phys_to_virt(pml4_pa) as *mut u64;
            // Single PML4E → the PDPT, RWX.
            *pml4 = (pdpt_pa & ADDR_MASK) | bits::READ | bits::WRITE | bits::EXEC;

            let pdpt = frames.phys_to_virt(pdpt_pa) as *mut u64;
            let count = if gib == 0 { 1 } else { gib.min(512) };
            for i in 0..count {
                let entry = ((i << 30) & ADDR_MASK)
                    | bits::READ
                    | bits::WRITE
                    | bits::EXEC
                    | bits::LARGE
                    | bits::MEMTYPE_WB;
                *pdpt.add(i as usize) = entry;
            }
        }

        // EPTP: PML4 addr | memtype WB (bits 2:0=6) | (page-walk length - 1)=3 at bits 5:3.
        let eptp = (pml4_pa & ADDR_MASK) | 6 | (3 << 3);
        Ok(Ept { pml4_pa, eptp })
    }

    #[inline]
    pub fn eptp(&self) -> u64 {
        self.eptp
    }

    #[inline]
    pub fn root_pa(&self) -> u64 {
        self.pml4_pa
    }

    /// Demote the 1-GiB entry covering `gpa` into 512 × 2-MiB entries so a hook
    /// can be placed at 2-MiB (and later 4-KiB) granularity.
    pub fn split_1g(&mut self, frames: &mut dyn FrameAllocator, gpa: u64) -> Result<(), VmmError> {
        let pdpt_idx = ((gpa >> 30) & 0x1FF) as usize;
        let pd_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;
        unsafe {
            let pdpt = self.pdpt_ptr(frames);
            let base = gpa & !((1 << 30) - 1);
            let pd = frames.phys_to_virt(pd_pa) as *mut u64;
            for i in 0..512u64 {
                *pd.add(i as usize) = ((base + (i << 21)) & ADDR_MASK)
                    | bits::READ
                    | bits::WRITE
                    | bits::EXEC
                    | bits::LARGE
                    | bits::MEMTYPE_WB;
            }
            *pdpt.add(pdpt_idx) = (pd_pa & ADDR_MASK) | bits::READ | bits::WRITE | bits::EXEC;
        }
        Ok(())
    }

    /// Change the permission bits on the entry mapping `gpa` (must already be at
    /// 4-KiB or 2-MiB granularity). Used to revoke `EXEC` for split-view hooks.
    ///
    /// Returns the previous entry so a hook can restore it.
    ///
    /// # Safety
    /// The walk assumes the tables were built by this module.
    pub unsafe fn set_perms(
        &mut self,
        frames: &mut dyn FrameAllocator,
        gpa: u64,
        perms: u64,
    ) -> Option<u64> {
        let pdpt = self.pdpt_ptr(frames);
        let pdpte = *pdpt.add(((gpa >> 30) & 0x1FF) as usize);
        if pdpte & bits::LARGE != 0 || pdpte & bits::READ == 0 {
            return None; // still a huge page / not present — caller must split first
        }
        let pd = frames.phys_to_virt(pdpte & ADDR_MASK) as *mut u64;
        let pde_idx = ((gpa >> 21) & 0x1FF) as usize;
        let pde = *pd.add(pde_idx);
        let prev = pde;
        *pd.add(pde_idx) = (pde & ADDR_MASK) | perms;
        Some(prev)
    }

    unsafe fn pdpt_ptr(&self, frames: &mut dyn FrameAllocator) -> *mut u64 {
        let pml4 = frames.phys_to_virt(self.pml4_pa) as *const u64;
        let pml4e = *pml4;
        frames.phys_to_virt(pml4e & ADDR_MASK) as *mut u64
    }
}
