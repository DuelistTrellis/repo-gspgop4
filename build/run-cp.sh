#!/usr/bin/env bash
# Usage: run-cp.sh <out-name> [extra env assignments...]
# Runs devirt on the live VM image with the standard baseline env, plus any extra flags passed as args.
set -e
cd "$HOME/work/nrs/NETReactorSlayer"
export DOTNET_ROOT="$HOME/.dotnet"
export DOTNET_ROOT_X64="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$PATH"
export VM_SEMANTICS=vm-analysis/handler_semantics.tsv
export VM_DELTAS=vm-analysis/handler_deltas.tsv
export VM_EXTRA_REFS=repro/deps
export VM_EH=1
export VM_ILVERIFY=ilverify
OUT="$1"; shift
for kv in "$@"; do export "$kv"; done
dotnet tools/necrobit-vmanalyzer/bin/Release/net10.0/vmanalyzer.dll devirt \
  vm-analysis/opcode_table_new.tsv.image.bin vm-analysis/opcode_table.tsv \
  vm-analysis/handlers.tsv vm-analysis/methodids.tsv \
  repro/MBLinkCluster.exe "$OUT" > "$OUT.log" 2>&1 || true
echo "=== $OUT ==="
grep -iE "verified|written|ilverify_fail|lowered" "$OUT.log" | tail -8
