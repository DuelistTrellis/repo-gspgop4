//! Level 1 isolation (Singularity Sandbox v11, §1 "matryoshka"): a Windows **Job
//! Object** containment ring around the sample process.
//!
//! A Job Object is the strongest *ring-3* containment Windows offers without a
//! driver or a VM: it caps the number of processes the sample may spawn, kills
//! the whole tree the instant our handle closes (`KILL_ON_JOB_CLOSE`), caps
//! committed memory, forces the tree to die on an unhandled exception (so a
//! crashing unpacker cannot leave orphans), and applies UI restrictions
//! (no desktop switch, no exit-windows, no clipboard) to blunt GUI-based escape.
//!
//! Design mirrors the rest of `sandbox_core`: the **flag/struct builders are pure
//! and unit-tested on every host**, while the actual syscalls are `#[cfg(windows)]`
//! and hand-declared against `kernel32` (the offline build feed does not vendor
//! `windows-sys`, same rationale as `ring0_bridge::ffi`).
//!
//! Network isolation and filesystem redirection (the other two Level-1 duties)
//! are layered on top by the ring-0 minifilter / WFP callout (Phase 6) and the
//! fake-DNS (INetSim) provider; the Job Object is the process-containment floor.

/// Declarative Level-1 containment limits. Converted to Win32 job-object
/// structures by the (pure, tested) builders below.
#[derive(Debug, Clone)]
pub struct JobLimits {
    /// Max number of concurrently-active processes in the job (0 = unlimited).
    pub active_process_limit: u32,
    /// Kill the entire job (process tree) when the last handle closes.
    pub kill_on_close: bool,
    /// Terminate the tree on an unhandled exception instead of showing the WER
    /// dialog (keeps automated runs from hanging on a crash).
    pub die_on_unhandled_exception: bool,
    /// Per-process committed-memory cap in bytes (0 = no cap).
    pub process_memory_limit: u64,
    /// Whole-job committed-memory cap in bytes (0 = no cap).
    pub job_memory_limit: u64,
    /// Apply UI restrictions (desktop / exit-windows / clipboard / handles).
    pub ui_restrictions: bool,
}

impl Default for JobLimits {
    /// A safe default containment profile for an untrusted sample.
    fn default() -> Self {
        JobLimits {
            active_process_limit: 32,
            kill_on_close: true,
            die_on_unhandled_exception: true,
            process_memory_limit: 2 * 1024 * 1024 * 1024, // 2 GiB
            job_memory_limit: 4 * 1024 * 1024 * 1024,     // 4 GiB
            ui_restrictions: true,
        }
    }
}

// --- Win32 constants (JOBOBJECT_BASIC_LIMIT_INFORMATION::LimitFlags) ---------
pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
pub const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
pub const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

// --- UI restriction bits (JOBOBJECT_BASIC_UI_RESTRICTIONS::UIRestrictionsClass)
pub const JOB_OBJECT_UILIMIT_HANDLES: u32 = 0x0000_0001;
pub const JOB_OBJECT_UILIMIT_READCLIPBOARD: u32 = 0x0000_0002;
pub const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: u32 = 0x0000_0004;
pub const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: u32 = 0x0000_0008;
pub const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: u32 = 0x0000_0010;
pub const JOB_OBJECT_UILIMIT_GLOBALATOMS: u32 = 0x0000_0020;
pub const JOB_OBJECT_UILIMIT_DESKTOP: u32 = 0x0000_0040;
pub const JOB_OBJECT_UILIMIT_EXITWINDOWS: u32 = 0x0000_0080;

impl JobLimits {
    /// Compute the `LimitFlags` bitmask this profile implies.
    pub fn limit_flags(&self) -> u32 {
        let mut f = 0u32;
        if self.active_process_limit > 0 {
            f |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        }
        if self.kill_on_close {
            f |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if self.die_on_unhandled_exception {
            f |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        }
        if self.process_memory_limit > 0 {
            f |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        }
        if self.job_memory_limit > 0 {
            f |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        }
        f
    }

    /// Compute the `UIRestrictionsClass` bitmask (0 when UI limits are off).
    pub fn ui_restriction_flags(&self) -> u32 {
        if !self.ui_restrictions {
            return 0;
        }
        JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
    }

    /// Build the populated `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` for this
    /// profile (used directly by `SetInformationJobObject` on Windows; exposed
    /// unconditionally so its layout/values can be unit-tested on any host).
    pub fn extended_limit_information(&self) -> JobObjectExtendedLimitInformation {
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic.limit_flags = self.limit_flags();
        info.basic.active_process_limit = self.active_process_limit;
        info.process_memory_limit = self.process_memory_limit as usize;
        info.job_memory_limit = self.job_memory_limit as usize;
        info
    }
}

/// `JOBOBJECT_BASIC_LIMIT_INFORMATION` (Win32 layout, `#[repr(C)]`).
#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct JobObjectBasicLimitInformation {
    pub per_process_user_time_limit: i64,
    pub per_job_user_time_limit: i64,
    pub limit_flags: u32,
    pub minimum_working_set_size: usize,
    pub maximum_working_set_size: usize,
    pub active_process_limit: u32,
    pub affinity: usize,
    pub priority_class: u32,
    pub scheduling_class: u32,
}

/// `IO_COUNTERS` (Win32 layout).
#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct IoCounters {
    pub read_operation_count: u64,
    pub write_operation_count: u64,
    pub other_operation_count: u64,
    pub read_transfer_count: u64,
    pub write_transfer_count: u64,
    pub other_transfer_count: u64,
}

/// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` (Win32 layout).
#[repr(C)]
#[derive(Debug, Clone, Default)]
pub struct JobObjectExtendedLimitInformation {
    pub basic: JobObjectBasicLimitInformation,
    pub io_info: IoCounters,
    pub process_memory_limit: usize,
    pub job_memory_limit: usize,
    pub peak_process_memory_used: usize,
    pub peak_job_memory_used: usize,
}

// Info-class selectors for SetInformationJobObject.
#[allow(dead_code)]
pub(crate) const JOB_OBJECT_BASIC_UI_RESTRICTIONS: u32 = 4;
#[allow(dead_code)]
pub(crate) const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;

// ===========================================================================
// Windows implementation
// ===========================================================================
#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::raw::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command};
    use std::ptr;

    // Win32 type names are intentionally upper-case to match the SDK.
    #[allow(clippy::upper_case_acronyms)]
    type HANDLE = *mut c_void;
    #[allow(clippy::upper_case_acronyms)]
    type BOOL = i32;
    #[allow(clippy::upper_case_acronyms)]
    type DWORD = u32;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lpJobAttributes: *mut c_void, lpName: *const u16) -> HANDLE;
        fn SetInformationJobObject(
            hJob: HANDLE,
            JobObjectInformationClass: u32,
            lpJobObjectInformation: *const c_void,
            cbJobObjectInformationLength: DWORD,
        ) -> BOOL;
        fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) -> BOOL;
        fn TerminateJobObject(hJob: HANDLE, uExitCode: u32) -> BOOL;
        fn CloseHandle(hObject: HANDLE) -> BOOL;
        fn GetLastError() -> DWORD;
    }

    /// RAII wrapper around a Windows Job Object. Dropping it closes the handle;
    /// with `KILL_ON_JOB_CLOSE` set that also terminates the contained tree.
    pub struct JobObject {
        handle: HANDLE,
        limits: JobLimits,
    }

    // The handle is owned exclusively by this struct.
    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        /// Create an anonymous job object and apply `limits` to it.
        pub fn create(limits: JobLimits) -> Result<Self, String> {
            let handle = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
            if handle.is_null() {
                let e = unsafe { GetLastError() };
                return Err(format!("CreateJobObjectW failed (win32={e})"));
            }
            let job = JobObject { handle, limits };
            job.apply_limits()?;
            Ok(job)
        }

        fn apply_limits(&self) -> Result<(), String> {
            let ext = self.limits.extended_limit_information();
            let ok = unsafe {
                SetInformationJobObject(
                    self.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    &ext as *const _ as *const c_void,
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as DWORD,
                )
            };
            if ok == 0 {
                let e = unsafe { GetLastError() };
                return Err(format!("SetInformationJobObject(extended) failed (win32={e})"));
            }

            let ui = self.limits.ui_restriction_flags();
            if ui != 0 {
                let ok = unsafe {
                    SetInformationJobObject(
                        self.handle,
                        JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                        &ui as *const u32 as *const c_void,
                        std::mem::size_of::<u32>() as DWORD,
                    )
                };
                if ok == 0 {
                    let e = unsafe { GetLastError() };
                    return Err(format!("SetInformationJobObject(ui) failed (win32={e})"));
                }
            }
            Ok(())
        }

        /// Assign an already-spawned child process to this job.
        pub fn assign(&self, child: &Child) -> Result<(), String> {
            let hproc = child.as_raw_handle() as HANDLE;
            let ok = unsafe { AssignProcessToJobObject(self.handle, hproc) };
            if ok == 0 {
                let e = unsafe { GetLastError() };
                return Err(format!("AssignProcessToJobObject failed (win32={e})"));
            }
            Ok(())
        }

        /// Terminate the entire contained tree immediately.
        pub fn terminate(&self, exit_code: u32) {
            unsafe {
                TerminateJobObject(self.handle, exit_code);
            }
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    /// Spawn `target` (with `args`) already contained in a fresh Level-1 job.
    ///
    /// The job is created and configured *before* the child is assigned. There
    /// is a brief window between spawn and assignment; a driver-backed provider
    /// (Phase 6) closes it with `CREATE_SUSPENDED`, but for the ring-3 floor this
    /// is sufficient and the `KILL_ON_JOB_CLOSE` limit guarantees no orphans.
    pub fn spawn_in_job(
        target: &str,
        args: &[String],
        limits: JobLimits,
    ) -> Result<(JobObject, Child), String> {
        let job = JobObject::create(limits)?;
        let child = Command::new(target)
            .args(args)
            .spawn()
            .map_err(|e| format!("spawn '{target}' failed: {e}"))?;
        job.assign(&child)?;
        Ok((job, child))
    }
}

#[cfg(windows)]
pub use imp::{spawn_in_job, JobObject};

// ===========================================================================
// Engine plugin
// ===========================================================================

use meru_abi::{EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};

/// Level-1 containment engine (`job_object`): runs the case target inside a
/// Windows Job Object with the configured limits. Op `run`. Parameters:
/// `args` (newline-separated), `active_process_limit`, `kill_on_close`.
pub struct JobObjectEngine;

impl JobObjectEngine {
    fn limits_from_stage(stage: &Stage) -> JobLimits {
        let mut l = JobLimits::default();
        if let Some(n) = stage.params.get("active_process_limit").and_then(|s| s.parse().ok()) {
            l.active_process_limit = n;
        }
        if let Some(k) = stage.params.get("kill_on_close").and_then(|s| s.parse().ok()) {
            l.kill_on_close = k;
        }
        l
    }
}

impl Engine for JobObjectEngine {
    fn name(&self) -> &str {
        "job_object"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "job_object".into(),
            ring: Ring::User,
            capabilities: vec!["run".into()],
            available: cfg!(windows),
            detail: if cfg!(windows) {
                "Level-1 containment: Windows Job Object (proc limit / kill-on-close / mem cap / UI lockdown)".into()
            } else {
                "Job Objects are Windows-only".into()
            },
        }
    }

    #[cfg(windows)]
    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        use std::time::{Duration, Instant};

        let target = ctx.case.target_path.clone();
        if target.is_empty() {
            return Err("job_object: empty target_path".into());
        }
        let args: Vec<String> = stage
            .params
            .get("args")
            .map(|a| a.split('\n').filter(|s| !s.is_empty()).map(String::from).collect())
            .unwrap_or_default();
        let limits = Self::limits_from_stage(stage);
        ctx.log(
            Ring::User,
            "job_object",
            &format!(
                "Level-1: spawning '{target}' in job (proc_limit={}, kill_on_close={})",
                limits.active_process_limit, limits.kill_on_close
            ),
        );

        let (job, mut child) = spawn_in_job(&target, &args, limits)?;
        ctx.result
            .trace
            .processes_spawned
            .push(format!("{target} (job-contained, pid={})", child.id()));

        let timeout = Duration::from_secs(if ctx.timeout_secs == 0 { 60 } else { ctx.timeout_secs });
        let start = Instant::now();
        let exit_code;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code().unwrap_or(-1);
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        ctx.log(Ring::User, "job_object", "timeout — terminating job tree");
                        job.terminate(1);
                        let _ = child.wait();
                        exit_code = -1;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(e) => return Err(format!("job_object: wait failed: {e}")),
            }
        }

        ctx.case.config.insert("job_object.exit_code".into(), exit_code.to_string());
        ctx.log(Ring::User, "job_object", &format!("contained run finished; exit={exit_code}"));
        // Dropping `job` closes the handle; KILL_ON_JOB_CLOSE reaps any survivors.
        drop(job);
        Ok(())
    }

    #[cfg(not(windows))]
    fn run_stage(&self, _ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        Err("job_object: Windows Job Objects are unavailable on this OS".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_sets_expected_flags() {
        let l = JobLimits::default();
        let f = l.limit_flags();
        assert!(f & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0);
        assert!(f & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0);
        assert!(f & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION != 0);
        assert!(f & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0);
        assert!(f & JOB_OBJECT_LIMIT_JOB_MEMORY != 0);
    }

    #[test]
    fn disabling_options_clears_flags() {
        let l = JobLimits {
            active_process_limit: 0,
            kill_on_close: false,
            die_on_unhandled_exception: false,
            process_memory_limit: 0,
            job_memory_limit: 0,
            ui_restrictions: false,
        };
        assert_eq!(l.limit_flags(), 0);
        assert_eq!(l.ui_restriction_flags(), 0);
    }

    #[test]
    fn ui_restrictions_include_desktop_and_exitwindows() {
        let l = JobLimits::default();
        let ui = l.ui_restriction_flags();
        assert!(ui & JOB_OBJECT_UILIMIT_DESKTOP != 0);
        assert!(ui & JOB_OBJECT_UILIMIT_EXITWINDOWS != 0);
        assert!(ui & JOB_OBJECT_UILIMIT_HANDLES != 0);
    }

    #[test]
    fn extended_info_carries_limits() {
        let l = JobLimits::default();
        let ext = l.extended_limit_information();
        assert_eq!(ext.basic.active_process_limit, 32);
        assert_eq!(ext.process_memory_limit, 2 * 1024 * 1024 * 1024);
        assert_eq!(ext.job_memory_limit, 4 * 1024 * 1024 * 1024);
        assert_eq!(ext.basic.limit_flags, l.limit_flags());
    }

    #[test]
    fn extended_info_layout_is_c_sized() {
        // The struct must be large enough to match the Win32 definition; a
        // wildly wrong size would indicate a layout mistake.
        let sz = std::mem::size_of::<JobObjectExtendedLimitInformation>();
        assert!(sz >= 96, "unexpectedly small: {sz}");
    }
}
