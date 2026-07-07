#!/usr/bin/env bash
# Relaunches the dumper after each anti-tamper-trap hang (exit 7) until it completes.
set -u
EXE=./bin/Release/net48/jithook.exe
TARGET="${1:-runtarget.exe}"
OUT="${2:-captured.bin}"
BUDGET="${3:-60}"
HANGMS="${4:-6000}"
MAXRUNS="${5:-80}"

rm -f "$OUT" "$OUT.done" "$OUT.bad"
for ((i=1; i<=MAXRUNS; i++)); do
  echo "===== run #$i ====="
  timeout 120 "$EXE" "$TARGET" "$OUT" "$BUDGET" "$HANGMS" 2>&1 | grep -E "resume|installed|Loaded|mapped|hang|DONE|budget|progress" | tail -6
  ec=${PIPESTATUS[0]}
  echo "exit=$ec  badcount=$(wc -l < "$OUT.bad" 2>/dev/null || echo 0)"
  if [[ "$ec" != "7" ]]; then
    echo "===== finished after $i run(s) ====="
    break
  fi
done
echo "captured.bin size: $(ls -la "$OUT" 2>/dev/null | awk '{print $5}')"
