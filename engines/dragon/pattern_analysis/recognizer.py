"""
Pattern Analysis Engine — rule-based + ML classification of VM patterns.

Combines signature matching, similarity analysis, and ML classification
to identify protection type, version, and handler semantics.
Works with the pattern database in data/patterns/*.json.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engines.dragon.orchestrator import ProtectionType

logger = logging.getLogger("meru.dragon.pattern")

# Built-in pattern signatures (extended by data/patterns/*.json)
BUILTIN_PATTERNS: dict[str, dict[str, Any]] = {
    "vmprotect_3_entry": {
        "bytes": "68????????E8",
        "mask": "FF00000000FF",
        "type": "VMPROTECT_3",
        "description": "VMP3 push imm32; call dispatcher",
        "confidence": 0.85,
    },
    "vmprotect_2_dispatch": {
        "bytes": "FF2485",
        "mask": "FFFFFF",
        "type": "VMPROTECT_2",
        "description": "VMP2 jmp [reg*4+table]",
        "confidence": 0.75,
    },
    "themida_entry": {
        "bytes": "9C60",
        "mask": "FFFF",
        "type": "THEMIDA",
        "description": "Themida pushfd; pushad VM entry",
        "confidence": 0.7,
    },
    "themida_mutex": {
        "bytes": "4F7265616E73",
        "mask": "FFFFFFFFFFFF",
        "type": "THEMIDA",
        "description": "Oreans string marker",
        "confidence": 0.95,
    },
    "code_virtualizer_entry": {
        "bytes": "EB01??68",
        "mask": "FFFF00FF",
        "type": "CODE_VIRTUALIZER",
        "description": "Code Virtualizer jmp+1 obfuscated entry",
        "confidence": 0.7,
    },
}

# Handler semantic patterns for classification
HANDLER_PATTERNS: dict[str, list[bytes]] = {
    "vAdd": [b"\x01", b"\x03"],        # add r/m, r  or  add r, r/m
    "vSub": [b"\x29", b"\x2B"],        # sub
    "vMul": [b"\xF7\xE0", b"\x0F\xAF"],  # mul / imul
    "vXor": [b"\x31", b"\x33"],        # xor
    "vAnd": [b"\x21", b"\x23"],        # and
    "vOr":  [b"\x09", b"\x0B"],        # or
    "vShl": [b"\xC1\xE0", b"\xD3\xE0"],  # shl
    "vShr": [b"\xC1\xE8", b"\xD3\xE8"],  # shr
    "vRol": [b"\xC1\xC0", b"\xD3\xC0"],  # rol
    "vRor": [b"\xC1\xC8", b"\xD3\xC8"],  # ror
    "vNot": [b"\xF7\xD0"],             # not
    "vNeg": [b"\xF7\xD8"],             # neg
    "vPush": [bytes([i]) for i in range(0x50, 0x58)],  # push reg
    "vPop":  [bytes([i]) for i in range(0x58, 0x60)],  # pop reg
    "vMov": [b"\x89", b"\x8B"],        # mov
    "vRet": [b"\xC3"],                 # ret
    "vCall": [b"\xE8"],                # call rel32
    "vJmp":  [b"\xE9", b"\xEB"],       # jmp
    "vNop":  [b"\x90"],                # nop
}


@dataclass
class PatternMatch:
    pattern_name: str = ""
    offset: int = 0
    confidence: float = 0.0
    protection_type: ProtectionType = ProtectionType.UNKNOWN
    version: str = ""
    layers: list[str] = field(default_factory=list)


@dataclass
class PatternResult:
    protection_type: ProtectionType = ProtectionType.UNKNOWN
    version: str = ""
    confidence: float = 0.0
    layers: list[str] = field(default_factory=list)
    matches: list[PatternMatch] = field(default_factory=list)
    # True when the verdict rests only on short, generic byte patterns
    # (push/call, pushfd/pushad, ...) that also occur in ordinary code — i.e.
    # the result is noise, not a real protector identification.
    inconclusive: bool = False
    evidence: list[str] = field(default_factory=list)


# A signature is only allowed to *set* a verdict on its own if it is specific
# enough — measured as the number of fully-fixed (non-wildcard) bytes in its
# mask. Short generic opcode fragments fall below this and can merely
# corroborate a specific hit, never drive the verdict by themselves.
_SPECIFIC_FIXED_BYTES = 4
# When only generic patterns match, require this many hits before reporting
# anything at all, and cap the confidence hard.
_MIN_GENERIC_MATCHES = 16
_GENERIC_CONF_CAP = 0.30


def _fixed_bytes(mask: bytes) -> int:
    """Count fully-fixed (0xFF) bytes in a mask — a proxy for specificity."""
    return sum(1 for b in mask if b == 0xFF)


class PatternEngine:
    """Rule-based pattern recognition for VM protectors."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.patterns = dict(BUILTIN_PATTERNS)
        self._load_external_patterns()

    def _load_external_patterns(self) -> None:
        """Load patterns from data/patterns/*.json if available."""
        patterns_dir = Path(__file__).parent.parent.parent.parent / "data" / "patterns"
        if not patterns_dir.exists():
            return
        for pf in patterns_dir.glob("*.json"):
            try:
                with open(pf) as f:
                    extra = json.load(f)
                if isinstance(extra, dict):
                    self.patterns.update(extra)
                    logger.debug("Loaded %d patterns from %s", len(extra), pf.name)
            except Exception as exc:
                logger.warning("Failed to load patterns from %s: %s", pf, exc)

    def detect_protection(self, data: bytes) -> PatternResult:
        """Scan binary for known protection patterns.

        Verdicts are driven only by *specific* signatures (>= ``_SPECIFIC_FIXED_BYTES``
        fixed bytes). Short generic opcode fragments — ``push imm32; call``,
        ``pushfd; pushad`` and friends, which appear in essentially every large
        binary — can corroborate a specific hit but can never set the verdict on
        their own. When nothing specific matches, the result is reported as
        ``inconclusive`` with a hard-capped confidence instead of confidently
        mislabelling ordinary code as "VMProtect".
        """
        result = PatternResult()
        matches: list[PatternMatch] = []
        # per protection type: specific hits and generic hits.
        specific: dict[ProtectionType, list[PatternMatch]] = {}
        generic: dict[ProtectionType, list[PatternMatch]] = {}

        for name, pattern in self.patterns.items():
            pattern_bytes = bytes.fromhex(pattern["bytes"].replace("?", "0"))
            mask_hex = pattern.get("mask", "F" * len(pattern["bytes"].replace("?", "0")))
            mask = bytes.fromhex(mask_hex.replace("?", "0"))
            is_specific = _fixed_bytes(mask) >= _SPECIFIC_FIXED_BYTES

            offsets = self._scan_with_mask(data, pattern_bytes, mask)
            for offset in offsets:
                pt = self._str_to_protection_type(pattern.get("type", ""))
                match = PatternMatch(
                    pattern_name=name,
                    offset=offset,
                    confidence=pattern.get("confidence", 0.5),
                    protection_type=pt,
                    version=pattern.get("version", ""),
                )
                matches.append(match)
                (specific if is_specific else generic).setdefault(pt, []).append(match)

        result.matches = matches
        if not matches:
            return result

        # 1) Prefer any protection type backed by a specific signature.
        if specific:
            best_pt = max(
                specific,
                key=lambda pt: max(m.confidence for m in specific[pt]),
            )
            hits = specific[best_pt]
            best = max(hits, key=lambda m: m.confidence)
            corroboration = len(generic.get(best_pt, []))
            result.protection_type = best_pt
            result.version = best.version
            # small corroboration bonus, capped at the signature's own ceiling.
            result.confidence = min(0.99, best.confidence + min(0.05, corroboration * 0.005))
            result.evidence = sorted({m.pattern_name for m in hits})
            result.layers = sorted({m.pattern_name.split("_")[0] for m in hits})
            return result

        # 2) Only generic fragments matched → noise unless overwhelmingly dense,
        #    and even then hard-capped and flagged inconclusive.
        best_pt = max(generic, key=lambda pt: len(generic[pt]))
        count = len(generic[best_pt])
        result.inconclusive = True
        result.evidence = sorted({m.pattern_name for m in generic[best_pt]})
        if count >= _MIN_GENERIC_MATCHES:
            result.protection_type = ProtectionType.UNKNOWN
            result.confidence = min(_GENERIC_CONF_CAP, 0.05 + count * 0.005)
            result.layers = []
        else:
            result.protection_type = ProtectionType.UNKNOWN
            result.confidence = 0.0
        return result

    def classify_handler(self, handler_bytes: bytes) -> tuple[str, float]:
        """Classify a VM handler by matching against known handler patterns."""
        best_name = "unknown"
        best_score = 0.0

        for name, patterns in HANDLER_PATTERNS.items():
            for pat in patterns:
                if pat in handler_bytes[:32]:
                    score = 0.7 + 0.1 * (len(pat) / 4)
                    if score > best_score:
                        best_score = score
                        best_name = name

        return best_name, best_score

    @staticmethod
    def _scan_with_mask(
        data: bytes, pattern: bytes, mask: bytes
    ) -> list[int]:
        """Scan data for pattern with wildcard mask. Returns list of offsets."""
        results: list[int] = []
        plen = min(len(pattern), len(mask))
        if plen == 0 or len(data) < plen:
            return results

        limit = min(len(data) - plen, 0x200000)
        for i in range(0, limit):
            match = True
            for j in range(plen):
                if mask[j] != 0 and (data[i + j] & mask[j]) != (pattern[j] & mask[j]):
                    match = False
                    break
            if match:
                results.append(i)
                if len(results) >= 100:
                    break
        return results

    @staticmethod
    def _str_to_protection_type(s: str) -> ProtectionType:
        mapping = {
            "VMPROTECT_2": ProtectionType.VMPROTECT_2,
            "VMPROTECT_3": ProtectionType.VMPROTECT_3,
            "THEMIDA": ProtectionType.THEMIDA,
            "CODE_VIRTUALIZER": ProtectionType.CODE_VIRTUALIZER,
            "CUSTOM_VM": ProtectionType.CUSTOM_VM,
        }
        return mapping.get(s.upper(), ProtectionType.UNKNOWN)
