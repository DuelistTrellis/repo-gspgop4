//! ANY.RUN REST API client engine.
//!
//! Submits a sample to the ANY.RUN interactive sandbox via its public API,
//! polls for the analysis result, and folds the report into the local case.
//!
//! Configuration (environment variables):
//!   - `MERU_ANYRUN_KEY` — API key (required)
//!   - `MERU_ANYRUN_URL` — base URL (default: `https://api.any.run`)

use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};

const DEFAULT_URL: &str = "https://api.any.run";

/// Whether the ANY.RUN back-end is configured (API key set).
pub fn is_configured() -> bool {
    std::env::var("MERU_ANYRUN_KEY").is_ok()
}

fn api_url() -> String {
    std::env::var("MERU_ANYRUN_URL").unwrap_or_else(|_| DEFAULT_URL.into())
}

fn api_key() -> String {
    std::env::var("MERU_ANYRUN_KEY").unwrap_or_default()
}

pub struct AnyRunEngine;

impl Engine for AnyRunEngine {
    fn name(&self) -> &str {
        "anyrun"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "anyrun".into(),
            ring: Ring::Remote,
            capabilities: vec!["run".into(), "report".into()],
            available: is_configured(),
            detail: if is_configured() {
                format!("ANY.RUN API at {}", api_url())
            } else {
                "set MERU_ANYRUN_KEY to enable ANY.RUN cloud analysis".into()
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        if !is_configured() {
            return Err("anyrun: MERU_ANYRUN_KEY not set".into());
        }

        let target = ctx.case.target_path.clone();
        let base = api_url();
        let key = api_key();

        ctx.log(
            Ring::Remote,
            "anyrun",
            "⚠ PRIVACY: submitting sample to ANY.RUN — ensure this is acceptable",
        );
        ctx.log(Ring::Remote, "anyrun", &format!("target: {target} → {base}"));

        let timeout_secs = if ctx.timeout_secs == 0 { 600 } else { ctx.timeout_secs };

        let (task_id, report_json) = crate::runtime()?.block_on(async move {
            let client = crate::http_client()?;
            let task_id = submit_sample(&client, &base, &key, &target).await?;
            let report = poll_task(&client, &base, &key, &task_id, timeout_secs).await?;
            Ok::<_, String>((task_id, report))
        })?;
        ctx.log(Ring::Remote, "anyrun", &format!("submitted, task_id={task_id}"));
        ctx.log(Ring::Remote, "anyrun", &format!("task {task_id} completed"));

        // Step 3: Store report artifact.
        if let Ok(art) = ctx.store.put_bytes(
            report_json.as_bytes(),
            ArtifactKind::Report,
            "anyrun",
            Some(format!("anyrun-task-{task_id}")),
            0,
        ) {
            ctx.result.artifacts.push(art);
        }

        // Step 4: Extract indicators.
        extract_indicators(ctx, &report_json);

        ctx.result.trace.loaded_modules.push(
            format!("anyrun:{}:task-{}:done", stage.engine, task_id),
        );
        Ok(())
    }
}

/// Best-effort reachability probe: GET the user info endpoint within `timeout`.
/// Returns `false` when unconfigured or unreachable.
pub async fn probe(client: &reqwest::Client, timeout: std::time::Duration) -> bool {
    if !is_configured() {
        return false;
    }
    let base = api_url();
    let key = api_key();
    let req = client
        .get(format!("{base}/v1/user"))
        .header(reqwest::header::AUTHORIZATION, format!("API-Key {key}"))
        .timeout(timeout);
    matches!(req.send().await, Ok(r) if r.status().is_success())
}

/// Submit a file to the ANY.RUN API. Returns the task UUID.
async fn submit_sample(
    client: &reqwest::Client,
    base: &str,
    key: &str,
    path: &str,
) -> Result<String, String> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("anyrun: read {path}: {e}"))?;
    let file_name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample")
        .to_string();
    let form = reqwest::multipart::Form::new()
        .part(
            "file",
            reqwest::multipart::Part::bytes(bytes).file_name(file_name),
        )
        .text("env_os", "windows")
        .text("env_bitness", "64");

    let resp = client
        .post(format!("{base}/v1/analysis"))
        .header(reqwest::header::AUTHORIZATION, format!("API-Key {key}"))
        .multipart(form)
        .send()
        .await
        .map_err(|e| format!("anyrun: submit failed: {e}"))?;
    let body = resp
        .text()
        .await
        .map_err(|e| format!("anyrun: read submit body: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| format!("anyrun: bad JSON: {e}"))?;
    v.get("data").and_then(|d| d.get("taskid"))
        .and_then(|t| t.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("anyrun: no taskid in response: {body}"))
}

/// Poll an ANY.RUN task until it reaches a terminal state.
async fn poll_task(
    client: &reqwest::Client,
    base: &str,
    key: &str,
    task_id: &str,
    timeout_secs: u64,
) -> Result<String, String> {
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(timeout_secs);

    loop {
        if start.elapsed() > timeout {
            return Err(format!("anyrun: task {task_id} timed out after {timeout_secs}s"));
        }

        if let Ok(resp) = client
            .get(format!("{base}/v1/analysis/{task_id}"))
            .header(reqwest::header::AUTHORIZATION, format!("API-Key {key}"))
            .send()
            .await
        {
            if let Ok(body) = resp.text().await {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                    let status = v.pointer("/data/status")
                        .and_then(|s| s.as_str()).unwrap_or("");
                    match status {
                        "done" | "completed" => return Ok(body),
                        "failed" | "error" => {
                            return Err(format!("anyrun: task {task_id} failed: {status}"));
                        }
                        _ => {} // pending/running — keep polling
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    }
}

/// Extract threat indicators from an ANY.RUN report into the case trace.
fn extract_indicators(ctx: &mut StageCtx, report_json: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(report_json) else { return };
    let t = &mut ctx.result.trace;

    // Threats / tags
    if let Some(threats) = v.pointer("/data/threats").and_then(|x| x.as_array()) {
        for threat in threats {
            if let Some(name) = threat.get("name").and_then(|n| n.as_str()) {
                t.yara_hits.push(format!("anyrun:{name}"));
            }
        }
    }

    // Network indicators
    if let Some(conns) = v.pointer("/data/network/connections").and_then(|x| x.as_array()) {
        for conn in conns {
            let ip = conn.get("ip").and_then(|i| i.as_str()).unwrap_or("?");
            let port = conn.get("port").and_then(|p| p.as_u64()).unwrap_or(0);
            t.network_endpoints.push(format!("{ip}:{port}"));
        }
    }
    if let Some(dns) = v.pointer("/data/network/dns").and_then(|x| x.as_array()) {
        for entry in dns {
            if let Some(q) = entry.get("query").and_then(|q| q.as_str()) {
                t.network_endpoints.push(format!("dns:{q}"));
            }
        }
    }

    // Process tree
    if let Some(procs) = v.pointer("/data/processes").and_then(|x| x.as_array()) {
        for proc in procs {
            if let Some(name) = proc.get("name").and_then(|n| n.as_str()) {
                t.processes_spawned.push(name.to_string());
            }
        }
    }

    // Verdict
    if let Some(verdict) = v.pointer("/data/scores/verdict/verdict")
        .and_then(|x| x.as_str())
    {
        ctx.result.report.verdict = format!("anyrun:{verdict}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_is_unavailable() {
        if std::env::var("MERU_ANYRUN_KEY").is_err() {
            assert!(!is_configured());
            let e = AnyRunEngine;
            assert!(!e.info().available);
        }
    }

    #[test]
    fn indicator_extraction() {
        let report = r#"{
            "data": {
                "threats": [{"name": "trojan_generic"}, {"name": "packer_vmprotect"}],
                "network": {
                    "connections": [{"ip": "192.168.1.1", "port": 443}],
                    "dns": [{"query": "c2.evil.com"}]
                },
                "processes": [{"name": "cmd.exe"}, {"name": "powershell.exe"}],
                "scores": {"verdict": {"verdict": "malicious"}}
            }
        }"#;
        let v: serde_json::Value = serde_json::from_str(report).unwrap();

        // Threats
        let threats: Vec<String> = v.pointer("/data/threats").unwrap().as_array().unwrap()
            .iter().filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(|s| format!("anyrun:{s}")))
            .collect();
        assert_eq!(threats, vec!["anyrun:trojan_generic", "anyrun:packer_vmprotect"]);

        // Network
        let conns: Vec<String> = v.pointer("/data/network/connections").unwrap().as_array().unwrap()
            .iter().map(|c| {
                let ip = c.get("ip").and_then(|i| i.as_str()).unwrap_or("?");
                let port = c.get("port").and_then(|p| p.as_u64()).unwrap_or(0);
                format!("{ip}:{port}")
            }).collect();
        assert_eq!(conns, vec!["192.168.1.1:443"]);

        // Verdict
        let verdict = v.pointer("/data/scores/verdict/verdict")
            .and_then(|x| x.as_str()).unwrap();
        assert_eq!(verdict, "malicious");
    }
}
