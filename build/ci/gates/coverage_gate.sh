#!/usr/bin/env bash
# Coverage gate: run the Rust workspace test suite under llvm-cov and fail if
# line coverage drops below MERU_COVERAGE_MIN (default 45%).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"
MIN="${MERU_COVERAGE_MIN:-45}"

if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  cargo install cargo-llvm-cov --locked || { echo "warn: cargo-llvm-cov unavailable, skipping gate"; exit 0; }
fi

echo "== cargo llvm-cov (workspace) =="
cargo llvm-cov --workspace --summary-only --json --output-path coverage.json || {
  echo "error: coverage run failed"; exit 1;
}

pct="$(python3 - <<'PY'
import json
d = json.load(open("coverage.json"))
print(round(d["data"][0]["totals"]["lines"]["percent"], 2))
PY
)"

echo "line coverage: ${pct}% (min ${MIN}%)"
awk -v p="$pct" -v m="$MIN" 'BEGIN { exit !(p+0 >= m+0) }' || {
  echo "error: coverage ${pct}% below minimum ${MIN}%"; exit 1;
}
echo "== coverage gate passed =="
