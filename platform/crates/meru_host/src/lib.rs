//! `meru_host` — the C-ABI cdylib that the C# GUI / CLI link against (plan §8.1,
//! R5: the GUI talks to *only* this). Every export is `extern "C"`, `#[no_mangle]`,
//! wrapped in `catch_unwind` (a panic must never unwind across the FFI boundary),
//! and returns heap `char*` JSON that the caller frees with `meru_free`.

// FFI exports intentionally accept raw pointers; each is individually wrapped in
// `unsafe {}` at the call site, and `catch_unwind` prevents unwinding.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use meru_abi::{CaseConfig, Event, RunRequest};
use meru_core::Core;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// Process-wide core. Created lazily on first use so `DllMain`/load stays trivial.
fn core() -> &'static Core {
    static CORE: OnceLock<Core> = OnceLock::new();
    CORE.get_or_init(|| {
        let root = std::env::var_os("MERU_STORE_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("meru-store"));
        let core = Core::new(root);
        // Phase 2: register the concrete sandbox providers (WSB / Sandboxie).
        sandbox_core::register(&core);
        // Phase 3: register the .NET agent (ClrMD/AsmResolver IL dumper).
        agent_core::register(&core);
        // Phase 4: register the analytics engine (YARA-X/Sigma/ATT&CK); this
        // overrides the Phase 0 `analysis` stub of the same name.
        analysis_core::register(&core);
        // Phase D2: register the MBA deobfuscation engine (e-graphs / equality
        // saturation, Masterplan v6.0 Innovation I).
        meru_mba::register(&core);
        // v11 P0: register the neuro-symbolic AI engine (local LLM hypothesis →
        // SMT/sampling verify → e-graph rule-mining; Singularity Sandbox).
        meru_ai::register(&core);
        // Phase D3: register the recursive provenance orchestrator (peels nested
        // layers to a fixpoint under budgets, Masterplan v6.0 "the brain").
        provenance_core::register(&core);
        // Phase D1: register the static CLR-unwrap engine (Costura / embedded
        // managed-assembly extraction straight from a .NET PE).
        clr_unwrap::register(&core);
        // Phase 7: register the ring -1 hypervisor engine (VT-x/AMD-V VMM).
        hypervisor::register(&core);
        // Phase 8: register the snapshot-fuzzing / TTD engine (D25).
        snapshot_fuzz::register(&core);
        // Phase 9: register the emulation engine (Unicorn worker + IL micro-emu).
        emu_core::register(&core);
        // Phase 10: register cloud sandbox engines (CAPEv2 + ANY.RUN).
        cloud_providers::register(&core);
        core
    })
}

// ---------------------------------------------------------------------------
// Subscriber registry: bridges the Rust EventBus to C callbacks.
// ---------------------------------------------------------------------------

type CEventCb = extern "C" fn(*const c_char, *mut c_void);

/// The callback + its opaque user pointer, bundled so the whole thing is captured
/// as one unit by the subscriber closure. Marked `Send`+`Sync` because we only
/// ever hand `user` straight back to the callback the caller registered.
struct CbBox {
    cb: CEventCb,
    user: *mut c_void,
}
unsafe impl Send for CbBox {}
unsafe impl Sync for CbBox {}

// Maps our external (stable) subscription ids to the EventBus internal ids so
// `meru_unsubscribe` works even though the bus assigns its own ids.
static SUBS: OnceLock<Mutex<Vec<(i32, i32)>>> = OnceLock::new();
static NEXT_SUB: AtomicI32 = AtomicI32::new(1);

fn subs() -> &'static Mutex<Vec<(i32, i32)>> {
    SUBS.get_or_init(|| Mutex::new(Vec::new()))
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// Allocate a C string from `s`; caller must release it with `meru_free`.
fn to_c(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        // s contained an interior NUL — return an empty JSON object instead.
        Err(_) => CString::new("{}").unwrap().into_raw(),
    }
}

fn err_json(msg: &str) -> *mut c_char {
    to_c(serde_json::json!({ "error": msg }).to_string())
}

/// Read a `*const c_char` into an owned `String` (lossy UTF-8).
unsafe fn from_c(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    Some(CStr::from_ptr(p).to_string_lossy().into_owned())
}

fn guard<F: FnOnce() -> *mut c_char>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(p) => p,
        Err(_) => err_json("panic in meru_host (caught)"),
    }
}

// ---------------------------------------------------------------------------
// Exports (plan §8.1).
// ---------------------------------------------------------------------------

/// Returns the host version as a static, NUL-terminated string. Do NOT free.
#[no_mangle]
pub extern "C" fn meru_version() -> *const c_char {
    VERSION.as_ptr() as *const c_char
}

/// `HostCaps` JSON (VT-x/EPT/IPT/altp2m/AMD/…). Free with `meru_free`.
#[no_mangle]
pub extern "C" fn meru_caps_json() -> *mut c_char {
    guard(|| match serde_json::to_string(core().caps()) {
        Ok(s) => to_c(s),
        Err(e) => err_json(&e.to_string()),
    })
}

/// Registered engines + capabilities as JSON. Free with `meru_free`.
#[no_mangle]
pub extern "C" fn meru_engines_json() -> *mut c_char {
    guard(|| match serde_json::to_string(&core().engines()) {
        Ok(s) => to_c(s),
        Err(e) => err_json(&e.to_string()),
    })
}

/// Available sandbox providers (for auto-select / GUI enablement). Free with `meru_free`.
#[no_mangle]
pub extern "C" fn meru_providers_json() -> *mut c_char {
    guard(|| match serde_json::to_string(&core().providers()) {
        Ok(s) => to_c(s),
        Err(e) => err_json(&e.to_string()),
    })
}

/// Open a case from a `CaseConfig` JSON string. Returns the `Case` JSON.
#[no_mangle]
pub extern "C" fn meru_open_case_json(cfg: *const c_char) -> *mut c_char {
    guard(|| {
        let Some(s) = (unsafe { from_c(cfg) }) else {
            return err_json("null cfg");
        };
        let cfg: CaseConfig = match serde_json::from_str(&s) {
            Ok(c) => c,
            Err(e) => return err_json(&format!("bad CaseConfig json: {e}")),
        };
        let case = core().open_case(cfg);
        match serde_json::to_string(&case) {
            Ok(s) => to_c(s),
            Err(e) => err_json(&e.to_string()),
        }
    })
}

/// Run a pipeline from a `RunRequest` JSON string. Returns the `RunResult` JSON.
#[no_mangle]
pub extern "C" fn meru_run_pipeline_json(req: *const c_char) -> *mut c_char {
    guard(|| {
        let Some(s) = (unsafe { from_c(req) }) else {
            return err_json("null request");
        };
        let req: RunRequest = match serde_json::from_str(&s) {
            Ok(r) => r,
            Err(e) => return err_json(&format!("bad RunRequest json: {e}")),
        };
        let res = core().run_pipeline(req);
        match serde_json::to_string(&res) {
            Ok(s) => to_c(s),
            Err(e) => err_json(&e.to_string()),
        }
    })
}

/// Run every registered module against `target` (a file path) and return a
/// `TargetSelftest` JSON with a per-module PASS/SKIP/FAIL verdict. Backs the
/// GUI "Test" button. Never launches the sample. Free with `meru_free`.
#[no_mangle]
pub extern "C" fn meru_selftest_target_json(target: *const c_char) -> *mut c_char {
    guard(|| {
        let Some(t) = (unsafe { from_c(target) }) else {
            return err_json("null target");
        };
        let report = core().target_selftest(&t);
        match serde_json::to_string(&report) {
            Ok(s) => to_c(s),
            Err(e) => err_json(&e.to_string()),
        }
    })
}

/// Subscribe to live events. Returns a subscription id (>0) or -1 on error.
/// The callback receives an `Event` JSON string (valid only for the call) and the
/// opaque `user` pointer supplied here.
#[no_mangle]
pub extern "C" fn meru_subscribe(cb: Option<CEventCb>, user: *mut c_void) -> c_int {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let Some(cb) = cb else { return -1 };
        let boxed = CbBox { cb, user };
        let internal = core().bus().subscribe(move |ev: &Event| {
            // `&boxed` forces the closure to capture the whole (Send+Sync) CbBox
            // rather than its individual fields (edition-2021 precise capture).
            let boxed = &boxed;
            if let Ok(json) = serde_json::to_string(ev) {
                if let Ok(c) = CString::new(json) {
                    (boxed.cb)(c.as_ptr(), boxed.user);
                }
            }
        });
        let ext = NEXT_SUB.fetch_add(1, Ordering::SeqCst);
        subs().lock().unwrap().push((ext, internal));
        ext
    }));
    r.unwrap_or(-1)
}

/// Cancel a subscription previously returned by `meru_subscribe`.
#[no_mangle]
pub extern "C" fn meru_unsubscribe(id: c_int) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut g = subs().lock().unwrap();
        if let Some(pos) = g.iter().position(|(ext, _)| *ext == id) {
            let (_, internal) = g.remove(pos);
            core().bus().unsubscribe(internal);
        }
    }));
}

/// Free a `char*` previously returned by any `*_json` export.
#[no_mangle]
pub extern "C" fn meru_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        drop(CString::from_raw(ptr));
    }
}
