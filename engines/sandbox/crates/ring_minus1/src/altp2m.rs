//! Alternate-EPT ("altp2m") split-view hooking (plan D24). Two EPT views map the
//! same guest page to *different* host frames: the **read/write view** exposes the
//! pristine bytes (so self-checking malware sees the original), while the **exec
//! view** maps a shadow copy that contains our breakpoint/trampoline and is marked
//! execute-only. A VMFUNC(EPTP_SWITCHING) in the guest — or, on the read-view, an
//! exec EPT-violation that flips the active view — toggles between them without a
//! VM-exit on the fast path.
//!
//! Fallback when the CPU lacks VMFUNC/#VE: a single view with a plain exec-only
//! EPT hook that VM-exits on execute and single-steps (slower; see `crate::vmexit`).

use crate::cpu::{FrameAllocator, VmmError};
use crate::ept::{bits, Ept};

/// Maximum simultaneous EPT views (matches Xen/DRAKVUF's typical altp2m count).
pub const MAX_VIEWS: usize = 4;

/// One installed split-view exec hook.
#[derive(Clone, Copy)]
pub struct Hook {
    /// Guest-physical address of the hooked page.
    pub gpa: u64,
    /// Host frame holding the shadow (patched) copy shown to instruction fetches.
    pub shadow_pa: u64,
    /// Saved original EPT entry for the read/write view, to restore on removal.
    pub original_entry: u64,
    pub active: bool,
}

impl Hook {
    const EMPTY: Hook = Hook {
        gpa: 0,
        shadow_pa: 0,
        original_entry: 0,
        active: false,
    };
}

/// The set of EPT views and the hooks layered on top of them.
pub struct Altp2m {
    views: [Option<Ept>; MAX_VIEWS],
    active: usize,
    hooks: [Hook; MAX_VIEWS * 8],
    hook_count: usize,
    /// True if VMFUNC/#VE is available; drives fast-path vs single-step fallback.
    pub vmfunc: bool,
}

impl Altp2m {
    pub fn new(base: Ept, vmfunc: bool) -> Self {
        let mut views = [const { None }; MAX_VIEWS];
        views[0] = Some(base);
        Altp2m {
            views,
            active: 0,
            hooks: [Hook::EMPTY; MAX_VIEWS * 8],
            hook_count: 0,
            vmfunc,
        }
    }

    #[inline]
    pub fn active_eptp(&self) -> Option<u64> {
        self.views[self.active].as_ref().map(|e| e.eptp())
    }

    #[inline]
    pub fn active_root(&self) -> Option<u64> {
        self.views[self.active].as_ref().map(|e| e.root_pa())
    }

    /// Create an additional view by cloning the identity map, so a hook can live
    /// in it without perturbing the default view.
    pub fn add_view(&mut self, frames: &mut dyn FrameAllocator, gib: u64) -> Result<usize, VmmError> {
        for (i, slot) in self.views.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Ept::identity(frames, gib)?);
                return Ok(i);
            }
        }
        Err(VmmError::OutOfMemory)
    }

    /// Switch the active view. The caller must push the new EPTP into the VMCS
    /// (via `CpuVirt::set_nested_root`) after this returns `Some`.
    pub fn switch(&mut self, view: usize) -> Option<u64> {
        if view >= MAX_VIEWS {
            return None;
        }
        self.views[view].as_ref()?;
        self.active = view;
        self.active_root()
    }

    /// Install a split-view exec hook on `gpa` in `view`. `shadow_pa` is a frame
    /// that already contains the patched bytes for instruction fetches. On the
    /// default (read) view the page is left readable/writable but execute is
    /// stripped, so an exec attempt faults and the VMM flips to `view`.
    pub fn install_hook(
        &mut self,
        frames: &mut dyn FrameAllocator,
        view: usize,
        gpa: u64,
        shadow_pa: u64,
    ) -> Result<(), VmmError> {
        if self.hook_count >= self.hooks.len() {
            return Err(VmmError::OutOfMemory);
        }

        // Ensure 2-MiB granularity around the target in both views.
        if let Some(ep) = self.views[0].as_mut() {
            ep.split_1g(frames, gpa)?;
        }
        // Strip EXEC on the read view so instruction fetches trap.
        let original = unsafe {
            self.views[0]
                .as_mut()
                .and_then(|ep| ep.set_perms(frames, gpa, bits::READ | bits::WRITE | bits::MEMTYPE_WB))
        }
        .ok_or(VmmError::OutOfMemory)?;

        // In the exec view, point the page at the shadow frame, exec-only.
        if let Some(ep) = self.views[view].as_mut() {
            ep.split_1g(frames, gpa)?;
            unsafe {
                ep.set_perms(frames, gpa, bits::EXEC | bits::MEMTYPE_WB);
            }
        }

        self.hooks[self.hook_count] = Hook {
            gpa,
            shadow_pa,
            original_entry: original,
            active: true,
        };
        self.hook_count += 1;
        Ok(())
    }

    /// Find the hook covering `gpa` (2-MiB aligned compare).
    pub fn hook_for(&self, gpa: u64) -> Option<&Hook> {
        let page = gpa & !((1 << 21) - 1);
        self.hooks[..self.hook_count]
            .iter()
            .find(|h| h.active && (h.gpa & !((1 << 21) - 1)) == page)
    }

    pub fn hook_count(&self) -> usize {
        self.hook_count
    }
}
