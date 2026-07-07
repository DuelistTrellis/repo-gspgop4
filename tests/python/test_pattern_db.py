"""Validate that bundled data/ assets are well-formed and consumed by dragon.

Run with: pytest tests/python -q   (from repo root)
"""
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA = REPO_ROOT / "data"


def test_pattern_files_are_valid_json_with_required_fields():
    pattern_files = sorted((DATA / "patterns").glob("*.json"))
    assert pattern_files, "expected at least one pattern DB under data/patterns"
    for pf in pattern_files:
        db = json.loads(pf.read_text())
        assert isinstance(db, dict) and db, f"{pf.name} must be a non-empty object"
        for name, entry in db.items():
            for key in ("bytes", "mask", "type", "confidence"):
                assert key in entry, f"{pf.name}:{name} missing '{key}'"
            assert 0.0 <= entry["confidence"] <= 1.0
            assert len(entry["bytes"]) == len(entry["mask"]), f"{pf.name}:{name} bytes/mask length mismatch"


def test_report_schema_is_valid_json_schema():
    schema = json.loads((DATA / "schemas" / "analysis_report.schema.json").read_text())
    assert schema.get("type") == "object"
    assert "verdict" in schema["properties"]


def test_recognizer_loads_external_patterns():
    """The dragon recognizer should merge data/patterns/*.json over its builtins."""
    import sys

    sys.path.insert(0, str(REPO_ROOT / "engines"))
    try:
        from dragon.pattern_analysis.recognizer import BUILTIN_PATTERNS, PatternRecognizer
    except Exception:  # pragma: no cover - dependency-light environments
        import pytest

        pytest.skip("dragon recognizer not importable in this environment")
        return

    rec = PatternRecognizer()
    # external patterns strictly extend the builtin set
    assert len(rec.patterns) >= len(BUILTIN_PATTERNS)
    external = json.loads((DATA / "patterns" / "vmprotect.json").read_text())
    for name in external:
        assert name in rec.patterns, f"external pattern {name} not loaded"
