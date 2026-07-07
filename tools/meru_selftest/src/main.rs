//! `meru-selftest` — standalone diagnostics for the MeruDevTools phases.
//!
//! Run it on any machine; it exercises every host-testable phase *in-process*
//! with known-answer assertions, probes the toolchain, and writes a timestamped
//! log next to the executable (and to `--out <path>` if given). Send that log
//! back and it tells us exactly which phase works and which does not.
//!
//! Coverage: v6.0 D0–D3 (MBA, provenance, CLR unwrap, W^X, Intel-PT TTD) plus
//! the v7.0/v8.0 host-testable models — Split-TLB (IX), RDTSC paravirt (X),
//! OEP density detector (D0), agnostic VM-dispatcher detection, hardware-ID
//! synthesizer (XII), and ECMA-335 AARE metadata repair (VIII).
//!
//! Exit code is 0 when every check passes, 1 otherwise — so it also works in CI.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use meru_abi::ArtifactKind;

/// Accumulates check results and renders the log.
struct Report {
    log: String,
    passed: usize,
    failed: usize,
}

impl Report {
    fn new() -> Self {
        Report { log: String::new(), passed: 0, failed: 0 }
    }

    fn line(&mut self, s: &str) {
        println!("{s}");
        let _ = writeln!(self.log, "{s}");
    }

    fn section(&mut self, title: &str) {
        self.line("");
        self.line(&format!("== {title} =="));
    }

    /// Record a check. `detail` is always logged; on failure it is highlighted.
    fn check(&mut self, name: &str, ok: bool, detail: &str) {
        if ok {
            self.passed += 1;
            self.line(&format!("  [PASS] {name}: {detail}"));
        } else {
            self.failed += 1;
            self.line(&format!("  [FAIL] {name}: {detail}"));
        }
    }

    /// Informational probe (never fails the run).
    fn info(&mut self, name: &str, detail: &str) {
        self.line(&format!("  [info] {name}: {detail}"));
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn probe(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    Some(s.lines().next().unwrap_or("").trim().to_string())
}

fn main() {
    let mut r = Report::new();
    r.line("MeruDevTools v6.0–v8.0 — self-test / diagnostics");
    r.line(&format!("timestamp (unix): {}", now_unix()));
    r.line(&format!("os/arch: {} / {}", std::env::consts::OS, std::env::consts::ARCH));

    environment(&mut r);
    check_mba(&mut r);
    check_provenance(&mut r);
    check_clr(&mut r);
    check_wx(&mut r);
    check_ttd(&mut r);
    // v7.0 / v8.0 host-testable models
    check_split_tlb(&mut r);
    check_tsc(&mut r);
    check_oep(&mut r);
    check_vmdetect(&mut r);
    check_hwid(&mut r);
    check_aare(&mut r);
    // v7.0 innovations V–VII + soft-restart, plus v8.0 D1/D2/anomaly models
    check_clr_bridge(&mut r);
    check_forcing(&mut r);
    check_harvest(&mut r);
    check_snapshot(&mut r);
    check_anomaly(&mut r);
    check_lifter(&mut r);
    check_framework(&mut r);
    check_sigscan(&mut r);
    // v7.0 Part 1 — .NET Reactor recovery models + Part 3 classifier
    check_necrobit(&mut r);
    check_delegates(&mut r);
    check_strdecrypt(&mut r);
    check_nativegen(&mut r);
    check_protector(&mut r);
    // v8.0 D3/D2/R&D host-testable models
    check_orchestrator(&mut r);
    check_synth(&mut r);
    check_vtil(&mut r);

    r.section("SUMMARY");
    let total = r.passed + r.failed;
    r.line(&format!("checks: {total}   passed: {}   failed: {}", r.passed, r.failed));
    let verdict = if r.failed == 0 {
        "ALL CHECKS PASSED"
    } else {
        "SOME CHECKS FAILED — send this log back for a fix"
    };
    r.line(&format!("verdict: {verdict}"));

    let path = out_path();
    match std::fs::File::create(&path).and_then(|mut f| f.write_all(r.log.as_bytes())) {
        Ok(_) => println!("\nlog written to: {}", path),
        Err(e) => eprintln!("\ncould not write log to {path}: {e}"),
    }

    std::process::exit(if r.failed == 0 { 0 } else { 1 });
}

/// Resolve the log path: `--out <path>`, else `meru-selftest-<unix>.log` next to
/// the executable (falling back to the working directory).
fn out_path() -> String {
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--out" {
            if let Some(p) = args.next() {
                return p;
            }
        }
    }
    let name = format!("meru-selftest-{}.log", now_unix());
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join(&name).to_string_lossy().into_owned();
        }
    }
    name
}

fn environment(r: &mut Report) {
    r.section("ENVIRONMENT / TOOLCHAIN (informational)");
    match probe("cargo", &["--version"]) {
        Some(v) => r.info("cargo", &v),
        None => r.info("cargo", "not found on PATH (only needed to rebuild)"),
    }
    match probe("rustc", &["--version"]) {
        Some(v) => r.info("rustc", &v),
        None => r.info("rustc", "not found on PATH"),
    }
    match probe("dotnet", &["--version"]) {
        Some(v) => r.info("dotnet", &v),
        None => r.info("dotnet", "not found on PATH (only needed for the WPF GUI / .NET engines)"),
    }
}

// ---------------------------------------------------------------------------
// D2 — MBA e-graph deobfuscation
// ---------------------------------------------------------------------------
fn check_mba(r: &mut Report) {
    r.section("D2 — MBA deobfuscation (e-graphs / equality saturation)");

    // Classic identity: (x ^ y) + 2*(x & y)  ==  x + y
    match meru_mba::simplify("(+ (^ x y) (* 2 (& x y)))") {
        Ok(s) => {
            let normalized = s.expr.replace(' ', "");
            let is_add_xy = normalized == "(+xy)" || normalized == "(+yx)";
            r.check(
                "mba.add_identity",
                is_add_xy,
                &format!("(x^y)+2*(x&y) => {}  ({}→{} nodes, -{:.0}%)",
                    s.expr, s.original_cost, s.simplified_cost, s.reduction() * 100.0),
            );
        }
        Err(e) => r.check("mba.add_identity", false, &format!("error: {e}")),
    }

    // Constant folding: (+ 2 3) => 5
    match meru_mba::simplify("(+ 2 3)") {
        Ok(s) => r.check("mba.const_fold", s.expr.trim() == "5", &format!("(+ 2 3) => {}", s.expr)),
        Err(e) => r.check("mba.const_fold", false, &format!("error: {e}")),
    }

    // Malformed input must error, not panic.
    let bad = meru_mba::simplify("(+ x").is_err();
    r.check("mba.rejects_garbage", bad, "malformed S-expr returns Err (no panic)");

    // Rewrite-rule auto-validation: simplify must never change the value.
    match meru_mba::validate_simplification("(- (+ (^ x y) (* 2 (& x y))) y)") {
        Ok((s, ok)) => r.check(
            "mba.rule_soundness",
            ok,
            &format!("simplify verified semantically equal over 256 samples => {}", s.expr),
        ),
        Err(e) => r.check("mba.rule_soundness", false, &format!("error: {e}")),
    }
    // The validator must also *catch* an unsound rewrite (x+y != x^y).
    let catches = matches!(meru_mba::equivalent("(+ x y)", "(^ x y)", 256), Ok(false));
    r.check("mba.rule_validator_rejects_unsound", catches, "equivalent(x+y, x^y) == false");
}

// ---------------------------------------------------------------------------
// D3 — recursive provenance orchestrator
// ---------------------------------------------------------------------------
fn check_provenance(r: &mut Report) {
    r.section("D3 — recursive provenance (peel to fixpoint under budgets)");
    use provenance_core::{run_provenance_loop, Budget, SignatureUnwrapper, StopReason};

    // A blob with an embedded PE must produce a child MappedImage node at depth 1.
    let mut blob = vec![0u8; 64];
    blob.extend_from_slice(b"MZ\x90\x00 embedded payload with PE header stub ...");
    let rep = run_provenance_loop(
        ArtifactKind::File,
        "dropper",
        &blob,
        &SignatureUnwrapper,
        Budget::default(),
    );
    let found_pe = rep.nodes.iter().any(|n| n.label.starts_with("embedded PE") && n.depth == 1);
    r.check(
        "prov.finds_embedded_pe",
        found_pe,
        &format!("{} node(s), stop={:?}, embedded PE at depth 1 = {}",
            rep.nodes.len(), rep.stop_reason, found_pe),
    );

    // Depth budget must cap recursion on a deep onion (SignatureUnwrapper on a
    // blob with no signatures simply reaches a fixpoint quickly).
    let plain = run_provenance_loop(
        ArtifactKind::File,
        "plain",
        b"no signatures here, just text",
        &SignatureUnwrapper,
        Budget::default(),
    );
    r.check(
        "prov.fixpoint_on_plain",
        plain.stop_reason == StopReason::Fixpoint && plain.nodes.len() == 1,
        &format!("plain input => {} node(s), stop={:?}", plain.nodes.len(), plain.stop_reason),
    );

    r.info("prov.ascii_tree", &format!("\n{}", rep.ascii_tree()));
}

// ---------------------------------------------------------------------------
// D1 — static CLR unwrap
// ---------------------------------------------------------------------------
fn check_clr(r: &mut Report) {
    r.section("D1 — static CLR unwrap (embedded managed assemblies)");

    // Build a minimal PE header (MZ + e_lfanew -> PE\0\0) and confirm is_pe.
    let mut pe = vec![0u8; 0x40];
    pe[0] = b'M';
    pe[1] = b'Z';
    let e_lfanew = 0x40u32;
    pe[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    pe.extend_from_slice(b"PE\0\0");
    r.check("clr.is_pe_accepts", clr_unwrap::is_pe(&pe), "MZ + PE\\0\\0 recognised as PE");

    let not_pe = !clr_unwrap::is_pe(b"not a pe at all");
    r.check("clr.is_pe_rejects", not_pe, "non-PE bytes rejected");

    // A raw resource region: [u32 len][MZ..PE payload]. scan_resource_region must
    // recover exactly one embedded assembly.
    let mut inner = vec![0u8; 0x40];
    inner[0] = b'M';
    inner[1] = b'Z';
    inner[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    inner.extend_from_slice(b"PE\0\0inner assembly body");
    let mut region = (inner.len() as u32).to_le_bytes().to_vec();
    region.extend_from_slice(&inner);
    let recovered = clr_unwrap::scan_resource_region(&region);
    r.check(
        "clr.scan_resource_region",
        recovered.len() == 1 && clr_unwrap::is_pe(&recovered[0].data),
        &format!("recovered {} embedded assembl(y/ies) from region", recovered.len()),
    );
}

// ---------------------------------------------------------------------------
// D0 — ring -1 W^X generic unpacker (host model)
// ---------------------------------------------------------------------------
fn check_wx(r: &mut Report) {
    r.section("D0 — W^X generic-unpacker policy (EPT model)");
    use hypervisor::wx::{Perm, WxMonitor};

    // W^X: a page requested W|X is mapped W-only (exec dropped).
    let enforced = WxMonitor::enforce(Perm::WRITE | Perm::EXEC);
    r.check(
        "wx.write_xor_exec",
        enforced.contains(Perm::WRITE) && !enforced.contains(Perm::EXEC),
        "requesting W|X yields W (exec revoked)",
    );

    // Write-then-execute on a page = one unpack (dump) event.
    let mut m = WxMonitor::new();
    m.on_write(0x1000);
    m.on_write(0x1000);
    let ev = m.on_exec(0x1000);
    r.check(
        "wx.unpack_event",
        ev.is_some() && m.dumps().len() == 1,
        &format!("W→X fired {} dump event(s) (writes_before_exec={})",
            m.dumps().len(), ev.map(|e| e.writes_before_exec).unwrap_or(0)),
    );

    // A never-written code page must NOT dump.
    let mut clean = WxMonitor::new();
    let none = clean.on_exec(0x2000).is_none();
    r.check("wx.clean_code_no_dump", none && clean.dumps().is_empty(), "pure code page does not dump");
}

// ---------------------------------------------------------------------------
// D0 — Intel-PT time-travel / rewind buffer (host model)
// ---------------------------------------------------------------------------
fn check_ttd(r: &mut Report) {
    r.section("D0 — Intel-PT time-travel / rewind buffer (model)");
    use hypervisor::ttd::{Edge, TraceBuffer};

    let mut t = TraceBuffer::new(8);
    t.push(Edge { from: 0x1000, to: 0x1010 });
    t.push(Edge { from: 0x1010, to: 0x1040 });
    t.push(Edge { from: 0x1040, to: 0x1010 });
    let flow = t.reconstruct();
    r.check(
        "ttd.reconstruct_flow",
        flow == vec![0x1000, 0x1010, 0x1040, 0x1010],
        &format!("reconstructed {:x?}", flow),
    );
    r.check(
        "ttd.rewind_last_visit",
        t.last_visit(0x1010) == Some(2),
        &format!("last visit to 0x1010 at edge index {:?}", t.last_visit(0x1010)),
    );

    // Ring buffer wraps and keeps only the most recent edges.
    let mut small = TraceBuffer::new(2);
    small.push(Edge { from: 1, to: 2 });
    small.push(Edge { from: 2, to: 3 });
    small.push(Edge { from: 3, to: 4 });
    r.check(
        "ttd.ring_wraps",
        small.wrapped() && small.edges() == vec![Edge { from: 2, to: 3 }, Edge { from: 3, to: 4 }],
        &format!("wrapped={}, retained {} edge(s)", small.wrapped(), small.edges().len()),
    );
}

// ---------------------------------------------------------------------------
// v8.0 Innovation IX — Split-TLB read/exec isolation (host model)
// ---------------------------------------------------------------------------
fn check_split_tlb(r: &mut Report) {
    r.section("v8 IX — Split-TLB (integrity-check evasion, read≠exec)");
    use hypervisor::split_tlb::SplitTlb;

    let original = b"\xEB\xFE encrypted-handler".to_vec();
    let cleaned = b"\x90\x90 devirtualized-clean".to_vec();
    let mut t = SplitTlb::new();
    t.split(0x1000, original.clone(), cleaned.clone());

    let read_ok = t.integrity_check_passes(0x1000, &original);
    let exec_bytes = t.on_exec(0x1000).map(|b| b.to_vec());
    r.check(
        "split_tlb.read_vs_exec",
        read_ok && exec_bytes.as_deref() == Some(&cleaned[..]) && t.is_split(0x1000),
        "integrity read sees original bytes while CPU executes cleaned page",
    );

    let (reads, execs) = t.access_counts(0x1000);
    r.check(
        "split_tlb.telemetry",
        reads == 1 && execs == 1,
        &format!("view counters: reads={reads}, execs={execs}"),
    );
}

// ---------------------------------------------------------------------------
// v8.0 Innovation X — RDTSC paravirtualization / anti-timing (host model)
// ---------------------------------------------------------------------------
fn check_tsc(r: &mut Report) {
    r.section("v8 X — RDTSC paravirtualization (anti-timing shield)");
    use hypervisor::tsc::{timed_region, TscVirt};

    let threshold = 10_000u64;
    let mut t = TscVirt::new(0);
    // A region whose servicing cost the VMM 500k real cycles.
    let observed = timed_region(&mut t, 200, 500_000);
    r.check(
        "tsc.hides_overhead",
        observed <= threshold && t.hidden_overhead() == 500_000,
        &format!("guest observed {observed} cyc (<= {threshold}); {} cyc overhead concealed",
            t.hidden_overhead()),
    );

    let mut mono = TscVirt::new(u64::MAX - 5);
    mono.advance_guest(100);
    r.check(
        "tsc.monotonic_saturating",
        mono.rdtsc() == u64::MAX,
        "counter saturates instead of wrapping backwards",
    );
}

// ---------------------------------------------------------------------------
// v8.0 Phase D0 — OEP heuristics + execution-density phase detector
// ---------------------------------------------------------------------------
fn check_oep(r: &mut Report) {
    r.section("v8 D0 — OEP heuristics (exec-density phase transition)");
    use hypervisor::oep::{is_prologue, OepDetector};

    r.check(
        "oep.prologue_recognition",
        is_prologue(&[0x55, 0x48, 0x89, 0xEC]) && !is_prologue(&[0xEB, 0xFE]),
        "recognises push rbp; mov rbp,rsp and rejects a jmp $",
    );

    let mut d = OepDetector::new(8);
    for i in 0..40 {
        d.on_exec(0x9000 + i, true, &[0xEB, 0xFE]); // unpack loop (fresh pages)
    }
    for _ in 0..8 {
        d.on_exec(0x1000, false, &[0xEB, 0xFE]); // density decays
    }
    let ev = d.on_exec(0x1000, false, &[0x55, 0x48, 0x89, 0xEC]); // land on prologue
    r.check(
        "oep.detects_transition",
        ev.is_some(),
        &format!("OEP found at {:#x} after unpack settled (density {}‰)",
            ev.map(|e| e.pfn).unwrap_or(0), ev.map(|e| e.density_milli).unwrap_or(0)),
    );
}

// ---------------------------------------------------------------------------
// v8.0 — agnostic VM-dispatcher detection by CFG topology
// ---------------------------------------------------------------------------
fn check_vmdetect(r: &mut Report) {
    r.section("v8 — agnostic VM-dispatcher detection (CFG star topology)");
    use analysis_core::vmdetect::{detect_dispatcher, Cfg, Params};

    // hub 0 -> 32 handlers, each looping back = classic interpreter loop.
    let mut cfg = Cfg::new();
    for h in 1..=32u32 {
        cfg.edge(0, h);
        cfg.edge(h, 0);
    }
    let rep = detect_dispatcher(&cfg, Params::default());
    r.check(
        "vmdetect.finds_dispatcher",
        rep.as_ref().map(|d| d.hub == 0 && d.fanout == 32).unwrap_or(false),
        &rep.as_ref().map(|d| format!("hub={}, fanout={}, returning={}, cyclomatic={}",
            d.hub, d.fanout, d.returning_handlers, d.cyclomatic))
            .unwrap_or_else(|| "no dispatcher detected".into()),
    );

    // Straight-line code must NOT be flagged.
    let mut line = Cfg::new();
    for i in 0..20u32 {
        line.edge(i, i + 1);
    }
    r.check(
        "vmdetect.no_false_positive",
        detect_dispatcher(&line, Params::default()).is_none(),
        "straight-line CFG is not misclassified as a VM",
    );
}

// ---------------------------------------------------------------------------
// v8.0 Innovation XII — generative hardware-ID synthesizer (anti-evasion)
// ---------------------------------------------------------------------------
fn check_hwid(r: &mut Report) {
    r.section("v8 XII — hardware-ID synthesizer (Zero-Day evasion mocking)");
    use hypervisor::hwid::{is_vm_mac, synthesize};

    let mut all_ok = true;
    for seed in 0..256u64 {
        let id = synthesize(seed);
        if is_vm_mac(&id.mac) || id.mac[0] & 0x03 != 0 {
            all_ok = false;
            break;
        }
    }
    let sample = synthesize(42);
    r.check(
        "hwid.never_looks_virtual",
        all_ok,
        &format!("256 seeds → 0 VM-vendor MACs; sample MAC={}, uuid={}",
            sample.mac_string(), sample.system_uuid),
    );
    r.check(
        "hwid.deterministic",
        synthesize(7) == synthesize(7) && synthesize(7) != synthesize(8),
        "same seed reproduces identity; different seed differs",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Innovation VIII — AARE ECMA-335 metadata validate/repair
// ---------------------------------------------------------------------------
fn check_aare(r: &mut Report) {
    r.section("v7 VIII — AARE (ECMA-335 metadata validate/repair)");
    use clr_unwrap::aare::{parse_metadata_root, repair, validate, METADATA_SIGNATURE};

    // Build a minimal metadata root: BSJB + version + a #~ and an oversized
    // #Strings stream (as a memory dump often has).
    let mut blob = Vec::new();
    blob.extend_from_slice(&METADATA_SIGNATURE.to_le_bytes());
    blob.extend_from_slice(&1u16.to_le_bytes()); // major
    blob.extend_from_slice(&1u16.to_le_bytes()); // minor
    blob.extend_from_slice(&0u32.to_le_bytes()); // reserved
    let ver = b"v4.0.30319\0\0"; // 12 bytes, 4-aligned
    blob.extend_from_slice(&(11u32).to_le_bytes());
    blob.extend_from_slice(ver);
    blob.extend_from_slice(&0u16.to_le_bytes()); // flags
    blob.extend_from_slice(&2u16.to_le_bytes()); // 2 streams
    // #~ (offset 0x10, size 8)
    blob.extend_from_slice(&0x10u32.to_le_bytes());
    blob.extend_from_slice(&0x08u32.to_le_bytes());
    blob.extend_from_slice(b"#~\0\0");
    // #Strings (offset 0x18, absurd size)
    blob.extend_from_slice(&0x18u32.to_le_bytes());
    blob.extend_from_slice(&0xFFFFu32.to_le_bytes());
    blob.extend_from_slice(b"#Strings\0\0\0\0");

    match parse_metadata_root(&blob) {
        Ok(root) => {
            let before = validate(&root, blob.len());
            r.check(
                "aare.parses_and_flags_corruption",
                root.has_table_stream() && !before.is_valid(),
                &format!("parsed root v='{}', {} stream(s), {} issue(s) before repair",
                    root.version, root.streams.len(), before.issues.len()),
            );
            let (fixed, log) = repair(&root, blob.len());
            let after = validate(&fixed, blob.len());
            r.check(
                "aare.repairs_to_valid",
                after.is_valid() && !log.actions.is_empty(),
                &format!("{} repair action(s) → root now valid = {}",
                    log.actions.len(), after.is_valid()),
            );
        }
        Err(e) => {
            r.check("aare.parses_and_flags_corruption", false, &format!("parse error: {e:?}"));
            r.check("aare.repairs_to_valid", false, "skipped (parse failed)");
        }
    }
}

// ---------------------------------------------------------------------------
// v7.0 Innovation V — Ring-1 ↔ CLR bridge (shared ring + EPT write-guard)
// ---------------------------------------------------------------------------
fn check_clr_bridge(r: &mut Report) {
    r.section("v7 V — Ring-1↔CLR bridge (shared ring + JIT write-guard)");
    use hypervisor::clr_bridge::{EptGuard, JitEvent, RingBuffer, WriteVerdict};

    let mut ring = RingBuffer::new(8);
    ring.publish(JitEvent { method_token: 0x0600_00AA, native_addr: 0x140_0000, len: 0x80 });
    ring.publish(JitEvent { method_token: 0x0600_00BB, native_addr: 0x140_1000, len: 0x40 });
    let mut guard = EptGuard::new();
    let synced = guard.sync_from(&mut ring);

    let tamper = guard.on_guest_write(0x140_0000, 5);
    r.check(
        "clr_bridge.rejects_jit_hook",
        synced == 2 && tamper == WriteVerdict::RejectedTamper { method_token: 0x0600_00AA },
        &format!("{synced} method(s) guarded; kernel hook on JIT code rejected"),
    );
    r.check(
        "clr_bridge.allows_unrelated_write",
        guard.on_guest_write(0x200_0000, 16) == WriteVerdict::Allowed,
        "writes outside guarded JIT regions pass through",
    );
}

// ---------------------------------------------------------------------------
// v7.0 VI / v8.0 XI — snapshot-based execution forcing / concolic cascades
// ---------------------------------------------------------------------------
fn check_forcing(r: &mut Report) {
    r.section("v7 VI / v8 XI — snapshot execution forcing (both branches)");
    use hypervisor::forcing::{force_execution, Block, Limits, MachineState, Program};

    // branch -> ("public" | "hidden_key"); a normal run only sees "public".
    let prog = Program {
        entry: 0,
        blocks: vec![
            Block::Branch { not_taken: 1, taken: 2 },
            Block::Reveal { label: "public" },
            Block::Reveal { label: "hidden_key" },
        ],
    };
    let rep = force_execution(&prog, &MachineState::default(), &Limits::default());
    r.check(
        "forcing.reveals_hidden_branch",
        rep.revealed_layers == vec!["hidden_key", "public"] && rep.forced_branches == 1,
        &format!("{} path(s), forced {} branch(es), revealed {:?}",
            rep.paths.len(), rep.forced_branches, rep.revealed_layers),
    );

    // A self-looping branch must terminate under limits (no hang).
    let loopy = Program { entry: 0, blocks: vec![Block::Branch { not_taken: 0, taken: 0 }] };
    let capped = force_execution(&loopy, &MachineState::default(), &Limits { max_paths: 8, max_depth: 8 });
    r.check("forcing.bounded_on_loops", capped.truncated, "loop exploration is bounded (truncates)");
}

// ---------------------------------------------------------------------------
// v7.0 Innovation VII — L1/L2 cache key harvester
// ---------------------------------------------------------------------------
fn check_harvest(r: &mut Report) {
    r.section("v7 VII — cache key harvester (capture before ZeroMemory)");
    use hypervisor::harvest::{CryptoOp, KeyHarvester};

    let mut h = KeyHarvester::new();
    let key: Vec<u8> = (1..=16).collect();
    let captured = h.on_crypto_touch(CryptoOp::AesNi, 0x5000, &key);
    h.on_zeromemory(0x5000, 16); // protector wipes the live buffer
    r.check(
        "harvest.recovers_key_before_wipe",
        captured && h.keys().len() == 1 && h.keys()[0].bytes == key,
        "128-bit AES key recovered despite subsequent ZeroMemory",
    );
    let rejected = !h.on_crypto_touch(CryptoOp::AesNi, 0x1, &[0u8; 16]);
    r.check("harvest.rejects_trivial", rejected, "all-zero / wrong-size operands are ignored");
}

// ---------------------------------------------------------------------------
// Ring-1 VMM snapshot manager + soft-restart on guest crash
// ---------------------------------------------------------------------------
fn check_snapshot(r: &mut Report) {
    r.section("Ring-1 — VMM checkpoint + soft-restart on crash");
    use hypervisor::snapshot::{GuestState, SnapshotManager};

    let mut m = SnapshotManager::new(4);
    m.checkpoint(GuestState { rip: 0x1000, image_hash: 1, tick: 1 });
    m.checkpoint(GuestState { rip: 0x2000, image_hash: 2, tick: 2 });
    let resume = m.on_crash();
    r.check(
        "snapshot.soft_restart",
        resume.as_ref().map(|s| s.rip) == Some(0x2000) && m.restarts() == 1,
        &format!("BSOD rolled back to last checkpoint rip={:#x}", resume.map(|s| s.rip).unwrap_or(0)),
    );
    let mut empty = SnapshotManager::new(2);
    r.check(
        "snapshot.fatal_without_checkpoint",
        empty.on_crash().is_none() && empty.fatal() == 1,
        "crash with no checkpoint is reported fatal (not silently lost)",
    );
}

// ---------------------------------------------------------------------------
// v8.0 §4.2 — behavioural-anomaly heuristic (deep-dive trigger)
// ---------------------------------------------------------------------------
fn check_anomaly(r: &mut Report) {
    r.section("v8 §4.2 — behavioural-anomaly heuristic (deep-dive)");
    use analysis_core::anomaly::{assess, shannon_entropy, Signals, Weights};

    let uniform: Vec<u8> = (0..=255).collect();
    r.check(
        "anomaly.entropy_metric",
        (shannon_entropy(&uniform) - 8.0).abs() < 1e-9 && shannon_entropy(&[7u8; 64]) == 0.0,
        "Shannon entropy: uniform=8.0 bits, constant=0.0 bits",
    );

    let packer = Signals {
        entropy_bits: 7.9,
        self_modifying_pages: 6,
        irregular_transfers: 40,
        total_transfers: 100,
        rwx_regions: 3,
    };
    let hot = assess(&packer, &Weights::default());
    let benign = assess(
        &Signals { entropy_bits: 5.0, total_transfers: 100, irregular_transfers: 1, ..Default::default() },
        &Weights::default(),
    );
    r.check(
        "anomaly.triggers_on_packer",
        hot.deep_dive && !benign.deep_dive,
        &format!("packer score={:.2} (deep-dive) vs benign score={:.2}", hot.score, benign.score),
    );
}

// ---------------------------------------------------------------------------
// v8.0 D2 — rule-based VM-handler → semantic-op lifter
// ---------------------------------------------------------------------------
fn check_lifter(r: &mut Report) {
    r.section("v8 D2 — VM-handler semantic lifter (AI-Graph core)");
    use analysis_core::lifter::{lift_handler, AluOp, Prim, SemOp};

    let push = lift_handler(&[Prim::Nop, Prim::PushConst(0x42)]);
    let add = lift_handler(&[Prim::Alu(AluOp::Add)]);
    let pop = lift_handler(&[Prim::Pop]);
    r.check(
        "lifter.classifies_handlers",
        push == SemOp::LoadConst(0x42) && add == SemOp::Binary(AluOp::Add) && pop == SemOp::PopOne,
        &format!("PUSH_IMM={push:?}, ALU={add:?}, POP={pop:?}"),
    );
}

// ---------------------------------------------------------------------------
// v8.0 D1 — cross-framework runtime detection
// ---------------------------------------------------------------------------
fn check_framework(r: &mut Report) {
    r.section("v8 D1 — cross-framework runtime detection");
    use analysis_core::framework::{detect, Framework};

    let dotnet = detect(b"....BSJB....mscoree.dll....").framework;
    let go = detect(b"x Go build ID: y runtime.morestack").framework;
    let il2 = detect(b"a global-metadata.dat il2cpp b").framework;
    r.check(
        "framework.detects_runtimes",
        dotnet == Framework::DotNet && go == Framework::Go && il2 == Framework::Il2Cpp,
        &format!(".NET={dotnet:?}, Go={go:?}, IL2CPP={il2:?}"),
    );
    r.check(
        "framework.unknown_when_bare",
        detect(&[0u8; 128]).framework == Framework::Unknown,
        "image with no runtime markers → Unknown (no false positive)",
    );
}

// ---------------------------------------------------------------------------
// v7.0 §5.2 — coreclr signature-scan offset adaptation
// ---------------------------------------------------------------------------
fn check_sigscan(r: &mut Report) {
    r.section("v7 §5.2 — coreclr signature-scan offset adaptation");
    use analysis_core::sigscan::{find, parse_pattern, resolve_rip_relative};

    // mov rax,[rip+0x10] at offset 2; 7-byte instruction → target = 9 + 0x10 = 25.
    let blob = [0x90u8, 0x90, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xC3, 0x00];
    let sig = parse_pattern("48 8B 05 ?? ?? ?? ??").expect("valid pattern");
    let off = find(&blob, &sig);
    let target = off.and_then(|o| resolve_rip_relative(&blob, o, 3, 7));
    r.check(
        "sigscan.finds_and_resolves",
        off == Some(2) && target == Some(25),
        &format!("AOB match at {off:?}, RIP-relative global resolved to {target:?}"),
    );
    r.check(
        "sigscan.no_match_is_none",
        find(&[0u8; 32], &parse_pattern("DE AD BE EF").unwrap()).is_none(),
        "absent pattern yields None (no panic)",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Part 1.1 — NecroBit / IL-method-stripping recovery
// ---------------------------------------------------------------------------
fn check_necrobit(r: &mut Report) {
    r.section("v7 Part 1.1 — NecroBit IL-method-stripping recovery");
    use clr_unwrap::necrobit::{op, pack_vault, recover_method, Recovery};

    // A genuine fat body: nop; ldc.i4.1; stloc.0; ldloc.0; ret
    let mut original = Vec::new();
    original.extend_from_slice(&0x3003u16.to_le_bytes()); // fat flags + 3-dword hdr
    original.extend_from_slice(&3u16.to_le_bytes()); // max_stack
    let code = [0x00u8, 0x17, 0x0a, 0x06, op::RET];
    original.extend_from_slice(&(code.len() as u32).to_le_bytes());
    original.extend_from_slice(&0x1100_0002u32.to_le_bytes()); // locals tok
    original.extend_from_slice(&code);

    let key = b"NrsAgent";
    let token = 0x0600_1234;
    let vault = pack_vault(&original, key, token);
    // On disk the method carries only a `ldnull; throw` stub (2-byte tiny body).
    let stub = [((2u8) << 2) | 0x2, op::LDNULL, op::THROW];

    let ok = matches!(recover_method(&stub, &vault, key, token), Recovery::Recovered(_));
    r.check(
        "necrobit.recovers_stripped_method",
        ok,
        "ldnull;throw stub + encrypted IL vault → valid method body recovered",
    );
    // Wrong key must be refused, never reinserted as garbage.
    let refused = matches!(
        recover_method(&stub, &vault, b"WRONG", token),
        Recovery::DecryptFailed
    );
    r.check(
        "necrobit.wrong_key_refused",
        refused,
        "bad key → DecryptFailed (no garbage reinserted)",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Part 1.3 — dynamic proxy-delegate collapsing
// ---------------------------------------------------------------------------
fn check_delegates(r: &mut Report) {
    r.section("v7 Part 1.3 — dynamic proxy-delegate collapsing");
    use clr_unwrap::delegates::{build_table, collapse, decode_token, CallSite, Collapsed, InitStep};

    let init = [InitStep { slot: 5, enc: 0x0600_00AA, key: 0x42 }];
    let table = build_table(&init);
    let want = decode_token(0x0600_00AA, 0x42);
    let sites = [
        CallSite { il_offset: 0x10, slot: 5 },
        CallSite { il_offset: 0x2c, slot: 99 },
    ];
    let out = collapse(&table, &sites);
    let direct = matches!(out[0], Collapsed::Direct { target, .. } if target == want);
    let unresolved = matches!(out[1], Collapsed::Unresolved { slot: 99, .. });
    r.check(
        "delegates.collapses_to_direct_call",
        direct,
        &format!("indirect invoke(slot 5) → direct call target {want:#010x}"),
    );
    r.check(
        "delegates.unknown_slot_left_alone",
        unresolved,
        "slot with no .cctor initialiser is not fabricated",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Part 1.4 — stack-trace-gated string decryption
// ---------------------------------------------------------------------------
fn check_strdecrypt(r: &mut Report) {
    r.section("v7 Part 1.4 — stack-trace-gated string decryption");
    use clr_unwrap::strdecrypt::{caller_hash, decrypt_as_caller, encrypt_string, recover_string, DecryptGate};

    let salt = 0xABCD;
    let key = 0x1234_5678;
    let gate = DecryptGate { expected_caller_hash: caller_hash("Ns.Klass.Decode", salt), salt, key };
    let secret = "https://api.internal/activate";
    let ct = encrypt_string(secret, key);

    // Naive invoke from the wrong frame is rejected.
    let rejected = decrypt_as_caller(&gate, &ct, "MeruTool.Dump").is_none();
    r.check(
        "strdecrypt.naive_invoke_rejected",
        rejected,
        "decryptor refuses a caller whose stack-frame hash mismatches",
    );
    // Spoofing the expected frame recovers the plaintext.
    let candidates = ["Ns.Klass.Ctor", "Ns.Klass.Decode", "Ns.Other.Run"];
    let ok = recover_string(&gate, &ct, &candidates).as_deref() == Some(secret);
    r.check(
        "strdecrypt.recovers_via_spoofed_frame",
        ok,
        "forging the gated caller frame yields the plaintext string",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Part 1.2 — managed→native codegen routing
// ---------------------------------------------------------------------------
fn check_nativegen(r: &mut Report) {
    r.section("v7 Part 1.2 — managed→native codegen routing");
    use analysis_core::nativegen::{route, MethodFacts, Route, SectionRange};

    let sections = vec![
        SectionRange { name: ".text".into(), rva_start: 0x2000, rva_end: 0x8000, executable: true },
        SectionRange { name: ".rdata".into(), rva_start: 0x8000, rva_end: 0xA000, executable: false },
    ];
    let managed = route(
        &MethodFacts { token: 1, has_real_il: true, native_entry_rva: None },
        &sections,
    );
    let vault = route(
        &MethodFacts { token: 2, has_real_il: false, native_entry_rva: None },
        &sections,
    );
    let native = route(
        &MethodFacts { token: 3, has_real_il: false, native_entry_rva: Some(0x2500) },
        &sections,
    );
    r.check(
        "nativegen.routes_three_ways",
        managed == Route::Managed && vault == Route::IlVault && native == Route::NativeLift,
        &format!("IL→{managed:?}, stripped→{vault:?}, native→{native:?}"),
    );
    let bad = route(
        &MethodFacts { token: 4, has_real_il: false, native_entry_rva: Some(0xF000) },
        &sections,
    );
    r.check(
        "nativegen.rejects_dangling_native_entry",
        bad == Route::UnresolvedNativeEntry,
        "native entry outside any executable section is not followed",
    );
}

// ---------------------------------------------------------------------------
// v7.0 Part 3 — protector-family classifier
// ---------------------------------------------------------------------------
fn check_protector(r: &mut Report) {
    r.section("v7 Part 3 — protector-family classifier (target matrix)");
    use analysis_core::protector::{classify, primary, Protector};

    let reactor = primary(b"....section .reactor .... NecroBit stub ....");
    let vmp = primary(b"..\x00.vmp0\x00..VMProtect..");
    r.check(
        "protector.identifies_family",
        reactor == Some(Protector::DotNetReactor) && vmp == Some(Protector::VmProtect),
        &format!(".reactor→{reactor:?}, .vmp0→{vmp:?}"),
    );
    // Matryoshka: Themida wrapping .NET Reactor → both reported.
    let hits = classify(b".themida\x00 WinLicense .reactor\x00 NecroBit");
    let fams: Vec<Protector> = hits.iter().map(|h| h.protector).collect();
    let both = fams.contains(&Protector::Themida) && fams.contains(&Protector::DotNetReactor);
    r.check(
        "protector.matryoshka_layers",
        both,
        "stacked Themida+Reactor → both families reported (multi-layer)",
    );
    r.check(
        "protector.clean_image_silent",
        classify(&[0u8; 256]).is_empty(),
        "unmarked image classifies as nothing (no false positive)",
    );
}

// ---------------------------------------------------------------------------
// v8.0 D3 — autonomous pipeline brain (phase-transition graph)
// ---------------------------------------------------------------------------
fn check_orchestrator(r: &mut Report) {
    r.section("v8 D3 — autonomous orchestrator (strategy graph)");
    use provenance_core::orchestrator::{plan, ArtifactFacts, Step};

    // Matryoshka: native-packed dropper → .NET Reactor with stripped IL + a VM.
    let facts = ArtifactFacts {
        packed_native: true,
        embedded_pe: true,
        is_dotnet: true,
        has_stripped_il: true,
        has_vm_dispatcher: true,
        protector_layers: 2,
    };
    let p = plan(&facts);
    let ordered = p.steps.first() == Some(&Step::NativeUnpackDump)
        && p.steps.last() == Some(&Step::Present)
        && p.contains(Step::DumpHiddenIl)
        && p.contains(Step::DevirtualizeVm)
        && p.contains(Step::RecursePeel);
    r.check(
        "orchestrator.matryoshka_full_pipeline",
        ordered,
        &format!("{} steps: dump→…→present, incl. IL-dump/devirt/recurse", p.steps.len()),
    );
    // A plain managed assembly gets a short, correct plan (no native/recurse).
    let simple = plan(&ArtifactFacts { is_dotnet: true, ..Default::default() });
    r.check(
        "orchestrator.simple_plan_is_minimal",
        !simple.contains(Step::NativeUnpackDump) && !simple.contains(Step::RecursePeel),
        "plain .NET assembly → no native-dump / no recursion steps",
    );
}

// ---------------------------------------------------------------------------
// v8.0 §5.1 — agnostic fuzzing: synthetic-protector round-trip
// ---------------------------------------------------------------------------
fn check_synth(r: &mut Report) {
    r.section("v8 §5.1 — synthetic-protector agnostic round-trip");
    use provenance_core::synth::{agnostic_roundtrip, payload, synthesize};
    use provenance_core::Budget;

    let mut all_ok = true;
    let mut depths = 0usize;
    for seed in 0u32..24 {
        let n = 1 + (seed as usize % 6);
        let p = payload(seed);
        let blob = synthesize(&p, n, seed.wrapping_mul(2_654_435_761));
        let rt = agnostic_roundtrip(&blob, Budget::default());
        all_ok &= rt.recovered_leaf == p && rt.reached_fixpoint && rt.depth == n;
        depths += n;
    }
    r.check(
        "synth.fuzz_round_trips_to_payload",
        all_ok,
        &format!("24 synthetic protectors ({depths} total layers) peeled back to payload, all fixpoint"),
    );
}

// ---------------------------------------------------------------------------
// v8.0 D2 — VTIL IR + semantics-preserving super-optimiser
// ---------------------------------------------------------------------------
fn check_vtil(r: &mut Report) {
    r.section("v8 D2 — VTIL super-optimiser (verified)");
    use analysis_core::lifter::AluOp;
    use analysis_core::vtil::{equivalent, optimize_verified, Operand, Vinsn};

    // (2 + 3) * 4 → folds to 20, and the optimiser certifies equivalence.
    let prog = vec![
        Vinsn::Push(Operand::Imm(2)),
        Vinsn::Push(Operand::Imm(3)),
        Vinsn::Binop(AluOp::Add),
        Vinsn::Push(Operand::Imm(4)),
        Vinsn::Binop(AluOp::Mul),
    ];
    let (opt, ok) = optimize_verified(&prog);
    r.check(
        "vtil.folds_and_verifies",
        ok && opt == vec![Vinsn::Push(Operand::Imm(20))],
        &format!("(2+3)*4 → {:?} (5→{} insns, verified equal)", opt, opt.len()),
    );
    // Soundness guard: the equivalence checker rejects a wrong rewrite.
    let a = vec![Vinsn::Push(Operand::Ext(0)), Vinsn::Push(Operand::Ext(1)), Vinsn::Binop(AluOp::Add)];
    let b = vec![Vinsn::Push(Operand::Ext(0)), Vinsn::Push(Operand::Ext(1)), Vinsn::Binop(AluOp::Xor)];
    r.check(
        "vtil.rejects_unsound_rewrite",
        !equivalent(&a, &b),
        "add ≠ xor over sampled externals (validator catches it)",
    );
}
