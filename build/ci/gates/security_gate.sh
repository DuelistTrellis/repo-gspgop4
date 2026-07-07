#!/usr/bin/env bash
# Security gate: dependency vulnerability audit for Rust + Python.
# Non-zero exit fails CI. Advisory-DB fetch failures are treated as soft (warn).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"
status=0

echo "== cargo-audit =="
if ! command -v cargo-audit >/dev/null 2>&1; then
  cargo install cargo-audit --locked || { echo "warn: cargo-audit install failed"; }
fi
if command -v cargo-audit >/dev/null 2>&1; then
  cargo audit || status=1
else
  echo "warn: skipping cargo audit (tool unavailable)"
fi

echo "== pip-audit (dragon) =="
python -m pip install --quiet --upgrade pip-audit || echo "warn: pip-audit install failed"
if python -m pip_audit --version >/dev/null 2>&1; then
  # Audit the dragon engine's declared dependencies if a lock/requirements exists.
  if [ -f engines/dragon/pyproject.toml ]; then
    python -m pip_audit --progress-spinner off -r <(python - <<'PY'
import tomllib, pathlib, sys
p = pathlib.Path("engines/dragon/pyproject.toml")
data = tomllib.loads(p.read_text())
deps = data.get("project", {}).get("dependencies", [])
sys.stdout.write("\n".join(deps))
PY
) || status=1
  fi
else
  echo "warn: skipping pip-audit (tool unavailable)"
fi

echo "== gate result: $status =="
exit $status
