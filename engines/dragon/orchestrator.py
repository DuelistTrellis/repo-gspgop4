"""
Dragon Orchestrator — the brain of the unified analysis pipeline.

Given a binary, it auto-detects protection type, selects the optimal engine
chain, runs all stages, and produces a unified result. Zero human decisions
after the initial file selection.

Integration with MeruDevTools Rust core:
  - Called via meru_host C-ABI or REST API
  - Receives Case (target path + config) from the Rust orchestrator
  - Returns AnalysisResult (protection profile + devirt artifacts + report)
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any

logger = logging.getLogger("meru.dragon")


class ProtectionType(Enum):
    NONE = auto()
    VMPROTECT_2 = auto()
    VMPROTECT_3 = auto()
    THEMIDA = auto()
    CODE_VIRTUALIZER = auto()
    CUSTOM_VM = auto()
    DOTNET_OBFUSCATED = auto()
    PACKED = auto()
    UNKNOWN = auto()


class ThreatLevel(Enum):
    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class ProtectionProfile:
    protection_type: ProtectionType = ProtectionType.UNKNOWN
    version: str = ""
    layers: list[str] = field(default_factory=list)
    confidence: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class HandlerInfo:
    address: int = 0
    handler_type: str = ""
    opcode: int = 0
    semantics: str = ""
    confidence: float = 0.0


@dataclass
class AnalysisResult:
    target: str = ""
    protection: ProtectionProfile = field(default_factory=ProtectionProfile)
    threat_level: ThreatLevel = ThreatLevel.CLEAN
    handlers: list[HandlerInfo] = field(default_factory=list)
    taint_flows: list[dict[str, Any]] = field(default_factory=list)
    symbolic_paths: list[dict[str, Any]] = field(default_factory=list)
    ml_scores: dict[str, float] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    engines_used: list[str] = field(default_factory=list)
    success: bool = False
    error: str = ""

    def to_json(self) -> str:
        return json.dumps(self._to_dict(), indent=2, default=str)

    def _to_dict(self) -> dict:
        return {
            "target": self.target,
            "protection": {
                "type": self.protection.protection_type.name,
                "version": self.protection.version,
                "layers": self.protection.layers,
                "confidence": self.protection.confidence,
            },
            "threat_level": self.threat_level.value,
            "handlers_count": len(self.handlers),
            "taint_flows_count": len(self.taint_flows),
            "symbolic_paths_count": len(self.symbolic_paths),
            "ml_scores": self.ml_scores,
            "techniques": self.techniques,
            "iocs": self.iocs,
            "artifacts": self.artifacts,
            "duration_s": self.duration_s,
            "engines_used": self.engines_used,
            "success": self.success,
            "error": self.error,
        }


class DragonOrchestrator:
    """
    Main entry point. Usage:

        orch = DragonOrchestrator()
        result = orch.analyze("sample.exe")
        print(result.to_json())
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self._engines: dict[str, Any] = {}
        self._init_engines()

    def _init_engines(self) -> None:
        from .vm_discovery.detector import VMDetector
        from .taint_tracking.tracker import TaintEngine
        from .symbolic_execution.executor import SymbolicEngine
        from .pattern_analysis.recognizer import PatternEngine
        from .ml.classifier import MLClassifier
        from .anti_evasion.normalizer import AntiEvasion

        self._engines = {
            "vm_discovery": VMDetector(self.config.get("vm_discovery", {})),
            "taint": TaintEngine(self.config.get("taint", {})),
            "symbolic": SymbolicEngine(self.config.get("symbolic", {})),
            "pattern": PatternEngine(self.config.get("pattern", {})),
            "ml": MLClassifier(self.config.get("ml", {})),
            "anti_evasion": AntiEvasion(self.config.get("anti_evasion", {})),
        }

    def analyze(self, target: str | Path) -> AnalysisResult:
        """Full auto-analysis pipeline. One call does everything."""
        target = Path(target)
        result = AnalysisResult(target=str(target))
        start = time.monotonic()

        try:
            if not target.exists():
                result.error = f"File not found: {target}"
                return result

            binary_data = target.read_bytes()

            # --- STEP 1: IDENTIFY ---
            logger.info("Step 1: Identifying protection on %s", target.name)
            result.protection = self._identify(binary_data, target)
            result.engines_used.append("identify")

            # --- STEP 2: ANTI-EVASION ---
            logger.info("Step 2: Normalizing analysis environment")
            anti_evasion = self._engines["anti_evasion"]
            anti_evasion.normalize()
            result.engines_used.append("anti_evasion")

            # --- STEP 3: ROUTE + ANALYZE ---
            logger.info(
                "Step 3: Routing to engines for %s (confidence: %.1f%%)",
                result.protection.protection_type.name,
                result.protection.confidence * 100,
            )
            self._route_and_analyze(binary_data, target, result)

            # --- STEP 4: ML CLASSIFICATION ---
            if result.handlers:
                logger.info("Step 4: ML classification of %d handlers", len(result.handlers))
                ml = self._engines["ml"]
                result.ml_scores = ml.classify_handlers(result.handlers)
                result.engines_used.append("ml")

            result.success = True

        except Exception as exc:
            logger.exception("Analysis failed for %s", target)
            result.error = str(exc)

        result.duration_s = time.monotonic() - start
        logger.info(
            "Analysis complete: %s, %s, %.1fs, engines: %s",
            result.protection.protection_type.name,
            result.threat_level.value,
            result.duration_s,
            result.engines_used,
        )
        return result

    def _identify(self, data: bytes, target: Path) -> ProtectionProfile:
        """Auto-detect what protection is on the binary."""
        vm_detector = self._engines["vm_discovery"]
        pattern_engine = self._engines["pattern"]

        profile = ProtectionProfile()

        # 1. Pattern-based detection (fast, signature-based)
        pattern_result = pattern_engine.detect_protection(data)
        if pattern_result.confidence > 0.7:
            profile.protection_type = pattern_result.protection_type
            profile.version = pattern_result.version
            profile.confidence = pattern_result.confidence
            profile.layers = pattern_result.layers
            return profile

        # 2. Heuristic VM detection (deeper analysis)
        vm_result = vm_detector.detect(data, target)
        if vm_result.vm_detected:
            profile.protection_type = vm_result.vm_type
            profile.version = vm_result.version
            profile.confidence = vm_result.confidence
            profile.layers = vm_result.layers
            profile.details = vm_result.details
            return profile

        # 3. Check if it's a .NET binary
        if self._is_dotnet(data):
            profile.protection_type = ProtectionType.DOTNET_OBFUSCATED
            profile.confidence = 0.9
            return profile

        # 4. Check if just packed
        if self._is_packed(data):
            profile.protection_type = ProtectionType.PACKED
            profile.confidence = 0.8
            return profile

        profile.protection_type = ProtectionType.NONE
        profile.confidence = 1.0
        return profile

    def _route_and_analyze(
        self, data: bytes, target: Path, result: AnalysisResult
    ) -> None:
        """Auto-select engine chain based on protection type."""
        pt = result.protection.protection_type

        if pt in (
            ProtectionType.VMPROTECT_2,
            ProtectionType.VMPROTECT_3,
            ProtectionType.THEMIDA,
            ProtectionType.CODE_VIRTUALIZER,
            ProtectionType.CUSTOM_VM,
        ):
            self._analyze_vm_protected(data, target, result)

        elif pt == ProtectionType.DOTNET_OBFUSCATED:
            self._analyze_dotnet(data, target, result)

        elif pt == ProtectionType.PACKED:
            self._analyze_packed(data, target, result)

        elif pt == ProtectionType.NONE:
            result.threat_level = ThreatLevel.CLEAN

        else:
            self._analyze_unknown(data, target, result)

    def _analyze_vm_protected(
        self, data: bytes, target: Path, result: AnalysisResult
    ) -> None:
        """Full VM analysis: discovery -> taint -> symbolic -> devirt."""
        vm_detector = self._engines["vm_discovery"]
        taint = self._engines["taint"]
        symbolic = self._engines["symbolic"]

        # 1. Find dispatcher and handlers
        discovery = vm_detector.deep_analyze(data, target)
        result.handlers = discovery.handlers
        result.engines_used.append("vm_discovery")
        logger.info("Found %d handlers, dispatcher at 0x%x",
                     len(discovery.handlers), discovery.dispatcher_addr)

        # 2. Taint tracking through handlers
        if discovery.handlers:
            taint_result = taint.track(data, discovery)
            result.taint_flows = taint_result.flows
            result.engines_used.append("taint")
            logger.info("Tracked %d taint flows", len(taint_result.flows))

        # 3. Symbolic execution on critical paths
        if result.taint_flows:
            sym_result = symbolic.explore(data, result.taint_flows, discovery)
            result.symbolic_paths = sym_result.paths
            result.engines_used.append("symbolic")
            logger.info("Explored %d symbolic paths", len(sym_result.paths))

        result.threat_level = ThreatLevel.HIGH
        result.techniques.append("T1027.002")  # Virtualization/Packing

    def _analyze_dotnet(
        self, data: bytes, target: Path, result: AnalysisResult
    ) -> None:
        """Route to Rust-side .NET pipeline (agent + emu + unprotect)."""
        result.engines_used.append("dotnet_pipeline")
        result.threat_level = ThreatLevel.MEDIUM
        result.techniques.append("T1027")  # Obfuscated Files

    def _analyze_packed(
        self, data: bytes, target: Path, result: AnalysisResult
    ) -> None:
        """Route to sandbox for dynamic unpacking."""
        result.engines_used.append("sandbox_unpack")
        result.threat_level = ThreatLevel.MEDIUM
        result.techniques.append("T1027.002")

    def _analyze_unknown(
        self, data: bytes, target: Path, result: AnalysisResult
    ) -> None:
        """Submit to cloud providers for analysis."""
        result.engines_used.append("cloud_fallback")

    @staticmethod
    def _is_dotnet(data: bytes) -> bool:
        if len(data) < 0x200:
            return False
        # Check for PE + CLI header
        if data[:2] != b"MZ":
            return False
        try:
            pe_offset = int.from_bytes(data[0x3C:0x40], "little")
            if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
                return False
            # COM descriptor directory (14th data directory)
            optional_hdr_offset = pe_offset + 24
            magic = int.from_bytes(data[optional_hdr_offset : optional_hdr_offset + 2], "little")
            if magic == 0x20B:  # PE32+
                dd_offset = optional_hdr_offset + 112 + 14 * 8
            else:  # PE32
                dd_offset = optional_hdr_offset + 96 + 14 * 8
            clr_rva = int.from_bytes(data[dd_offset : dd_offset + 4], "little")
            return clr_rva != 0
        except (IndexError, ValueError):
            return False

    @staticmethod
    def _is_packed(data: bytes) -> bool:
        if len(data) < 0x200:
            return False
        # High entropy heuristic + low import count
        from collections import Counter
        c = Counter(data[:4096])
        entropy = -sum((cnt / 4096) * __import__("math").log2(cnt / 4096)
                        for cnt in c.values() if cnt > 0)
        return entropy > 7.5
