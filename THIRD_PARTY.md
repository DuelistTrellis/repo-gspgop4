# Third-party components

MeruDevTools follows a *port-and-improve* policy (plan §6). Every borrowed
component is tracked with its **mode**:

- **LINK** — used unmodified as a dependency (crate / NuGet / submodule).
- **PORT** — forked into `ported/` and enhanced; provenance kept in the fork.
- **VENDOR-FORK** — vendored under `third_party/` with our changes as patch-sets
  in `patches/`.

| Component | Upstream | License | Mode | Where |
|-----------|----------|---------|------|-------|
| dnlib | https://github.com/0xd4d/dnlib | MIT | LINK | unprotect engine |
| de4dot.blocks | https://github.com/de4dot/de4dot | GPL-3.0 | PORT | `engines/unprotect/De4dot*` |
| Harmony | https://github.com/pardeike/Harmony | MIT | LINK | CLR agent / jit hook |
| Echo | https://github.com/Washi1337/Echo | MIT | PORT | `engines/unprotect/Eaz/deps/Echo` |
| EazyDevirt | https://github.com/puff/EazyDevirt | (see upstream) | PORT | `engines/unprotect/Eaz` |
| VMAttack | https://github.com/Maddobserver/VMAttack (fork) | (see upstream) | PORT | `engines/unprotect/VMAttack` |
| serde / serde_json | https://serde.rs | MIT/Apache-2.0 | LINK | `platform/crates/*` |
| sha2 (RustCrypto) | https://github.com/RustCrypto/hashes | MIT/Apache-2.0 | LINK | `meru_core` artifact store |

Planned (later phases), to be added here when integrated:

| Component | Upstream | License | Mode |
|-----------|----------|---------|------|
| yara-x | https://github.com/VirusTotal/yara-x | BSD-3-Clause | LINK (analysis) |
| Sigma rules | https://github.com/SigmaHQ/sigma | DRL-1.1 | VENDOR-FORK (`rules/`) |
| Unicorn / Qiling | https://github.com/unicorn-engine ; https://github.com/qilingframework | GPL-2.0 | LINK (emu worker, separate process) |
| windows-drivers-rs | https://github.com/microsoft/windows-drivers-rs | MIT/Apache-2.0 | LINK (optional ring 0) |
| AsmResolver | https://github.com/Washi1337/AsmResolver | MIT | LINK (unprotect — PE/metadata rebuild) |
| OldRod (KoiVM) | https://github.com/Washi1337/OldRod | GPL-3.0 (verify) | PORT (`ported/oldrod_koivm/`) |
| de4dotEx | https://github.com/GDATAAdvancedAnalytics/de4dotEx | GPL-3.0 | VENDOR-FORK / PORT (unprotect) |
| VTIL-Core | https://github.com/vtil-project/VTIL-Core | BSD-3 (verify) | LINK/PORT (native-VM IR, emu) |
| VMDragonSlayer | https://github.com/poppopjmp/VMDragonSlayer | verify | PORT ideas (analysis + unprotect) |
| UnConfuserEx ⚠ | https://github.com/Zypherion-Technologies/UnConfuserEx | verify | PORT ideas **after audit** (see plan §6.x) |

> GPL-licensed components (de4dot, de4dotEx, OldRod, Unicorn) are compatible with
> this project's GPL-3.0 license. Note Unicorn/Qiling run as a **separate process
> worker** (plan §5) to keep licensing boundaries clean.
>
> ⚠ **UnConfuserEx** (`Zypherion-Technologies`) is flagged by OffSeq Radar as
> potentially malicious/typosquatted. It is **not** added as a dependency and its
> binaries are **not** run; only unpacking ideas are ported after a manual source
> audit (plan §6.x, boundary §13).
