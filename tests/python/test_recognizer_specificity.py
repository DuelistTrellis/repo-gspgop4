"""Regression tests for the dragon PatternEngine specificity gate.

Previously the recognizer reported "VMPROTECT_3 (0.85)" on any large binary
because short generic opcode fragments (``push imm32; call``, ``pushfd; pushad``)
match ordinary code everywhere. These tests pin the fixed behaviour:

  * generic-only matches never set a confident verdict (inconclusive, capped);
  * a specific marker (the Oreans string, the VMProtect-3 VM-enter context save)
    still drives a real, high-confidence identification.

Run with: pytest tests/python -q   (from repo root)
"""
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
# match the recognizer's own `engines.dragon.*` imports so ProtectionType is the
# *same* enum object (import path identity matters for enum equality).
sys.path.insert(0, str(REPO_ROOT))

try:
    from engines.dragon.orchestrator import ProtectionType
    from engines.dragon.pattern_analysis.recognizer import (
        _GENERIC_CONF_CAP,
        PatternEngine,
    )
except Exception:  # pragma: no cover - dependency-light environments
    pytest.skip("dragon recognizer not importable", allow_module_level=True)


def test_generic_opcode_noise_is_inconclusive():
    # a buffer full of push-imm32; call and pushfd; pushad — noise, not a VM.
    data = (b"\x68\x11\x22\x33\x44\xE8\x9C\x60" * 4096)
    res = PatternEngine().detect_protection(data)
    assert res.inconclusive is True
    assert res.confidence <= _GENERIC_CONF_CAP
    # must NOT confidently claim VMProtect from generic bytes.
    assert res.protection_type == ProtectionType.UNKNOWN


def test_oreans_marker_drives_themida_verdict():
    data = b"\x00" * 512 + b"Oreans" + b"\x00" * 512
    res = PatternEngine().detect_protection(data)
    assert res.protection_type == ProtectionType.THEMIDA
    assert res.confidence >= 0.9
    assert res.inconclusive is False


def test_vmprotect3_vm_enter_context_save_is_specific():
    # 9C 50..57 9C = pushfd; push eax..edi; pushfd — the VMP3 VM-enter save.
    seq = bytes.fromhex("9C50515253545556579C")
    data = b"\x90" * 256 + seq + b"\x90" * 256
    res = PatternEngine().detect_protection(data)
    assert res.protection_type == ProtectionType.VMPROTECT_3
    assert res.confidence >= 0.8
    assert res.inconclusive is False


def test_empty_input_is_clean():
    res = PatternEngine().detect_protection(b"")
    assert res.protection_type == ProtectionType.UNKNOWN
    assert res.confidence == 0.0
    assert res.matches == []
