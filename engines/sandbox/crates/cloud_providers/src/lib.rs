//! `cloud_providers` — remote sandbox engines: CAPEv2 and ANY.RUN (Phase 10).
//!
//! Each cloud back-end is an `meru_core::Engine` that submits the target to a
//! remote analysis service via REST, polls for completion, and folds the returned
//! report/artifacts into the local case. They run at `Ring::Remote` and are
//! explicitly selected by the user (auto-select never picks Remote over a local
//! provider, per plan D07 / Appendix A).
//!
//! **Privacy notice (plan §13):** submitting samples to external services may
//! expose confidential binaries. The engine logs a warning and the GUI shows a
//! consent prompt before any upload.

pub mod cape;
pub mod anyrun;

use std::sync::Arc;
use std::time::Duration;

use meru_abi::{EngineInfo, ProviderInfo, Ring};
use meru_core::engine::Engine;

/// Build a fresh single-threaded tokio runtime for a blocking `run_stage` call.
///
/// Each stage owns its runtime so the crate stays free of global state and the
/// runtime is torn down when the stage returns (the orchestrator drives stages
/// from arbitrary threads, so a shared multi-thread runtime is unnecessary).
pub fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cloud: tokio runtime: {e}"))
}

/// A `reqwest` client with sane timeouts shared by the cloud back-ends.
pub fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .user_agent("MeruDevTools/0.5 cloud")
        .build()
        .map_err(|e| format!("cloud: http client: {e}"))
}

/// Probe both configured cloud back-ends' reachability concurrently.
///
/// Returns `(cape_ok, anyrun_ok)`. Each probe is best-effort and short; an
/// unconfigured or unreachable provider simply reports `false`. This is the
/// parallel-probe entry point the orchestrator uses to decide which remote
/// engines are live before offering them.
pub fn probe_reachable(timeout: Duration) -> (bool, bool) {
    let Ok(rt) = runtime() else {
        return (false, false);
    };
    rt.block_on(async move {
        let client = match http_client() {
            Ok(c) => c,
            Err(_) => return (false, false),
        };
        let cape = cape::probe(&client, timeout);
        let anyrun = anyrun::probe(&client, timeout);
        tokio::join!(cape, anyrun)
    })
}

/// Register both cloud engines on a core instance.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(cape::CapeEngine));
    core.register_engine(Arc::new(anyrun::AnyRunEngine));
}

/// Provider descriptors for both cloud back-ends.
pub fn descriptors() -> Vec<ProviderInfo> {
    vec![
        ProviderInfo {
            kind: "Cape".into(),
            ring: Ring::Remote,
            available: cape::is_configured(),
            detail: if cape::is_configured() {
                format!("CAPEv2 API at {}", cape::api_url())
            } else {
                "set MERU_CAPE_URL and MERU_CAPE_KEY to enable".into()
            },
        },
        ProviderInfo {
            kind: "AnyRun".into(),
            ring: Ring::Remote,
            available: anyrun::is_configured(),
            detail: if anyrun::is_configured() {
                "ANY.RUN API configured".into()
            } else {
                "set MERU_ANYRUN_KEY to enable".into()
            },
        },
    ]
}

/// Infos for both engines (for engine registry).
pub fn infos() -> Vec<EngineInfo> {
    vec![
        cape::CapeEngine.info(),
        anyrun::AnyRunEngine.info(),
    ]
}
