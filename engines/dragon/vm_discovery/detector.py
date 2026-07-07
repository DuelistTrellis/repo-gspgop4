"""
VM Discovery Engine — auto-detect VM-based protection schemes.

Techniques:
  - Dispatcher loop detection (control flow graph analysis)
  - Handler table identification (memory pattern scanning)
  - VM entry/exit signature matching (VMProtect, Themida, custom)
  - Nested VM heuristics (layered protection)
  - Bytecode structure analysis
"""

from __future__ import annotations

import struct
import logging
from dataclasses import dataclass, field
from typing import Any

from engines.dragon.orchestrator import ProtectionType, HandlerInfo

logger = logging.getLogger("meru.dragon.vm_discovery")

# VMProtect dispatcher signatures (common patterns)
VMP_SIGNATURES = [
    # VMP3 push reg; call dispatcher pattern
    bytes([0x68]),  # push imm32 (VM entry)
    bytes([0xE8]),  # call rel32 (dispatcher)
    # VMP2 jmp-table dispatcher
    bytes([0xFF, 0x24]),  # jmp [reg*scale+base]
]

# Themida dispatcher signatures
THEMIDA_SIGNATURES = [
    bytes([0x9C]),  # pushfd (save flags at VM entry)
    bytes([0x60]),  # pushad (save all regs at VM entry)
]


@dataclass
class VMDiscoveryResult:
    vm_detected: bool = False
    vm_type: ProtectionType = ProtectionType.UNKNOWN
    version: str = ""
    confidence: float = 0.0
    layers: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    dispatcher_addr: int = 0
    handler_table_addr: int = 0
    handlers: list[HandlerInfo] = field(default_factory=list)
    bytecode_addr: int = 0
    bytecode_size: int = 0


class VMDetector:
    """Detects and classifies VM-based binary protection."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.min_handler_count = self.config.get("min_handler_count", 8)
        self.dispatcher_threshold = self.config.get("dispatcher_threshold", 0.7)

    def detect(self, data: bytes, target: Any = None) -> VMDiscoveryResult:
        """Quick detection pass — is there a VM at all?"""
        result = VMDiscoveryResult()

        if len(data) < 0x200 or data[:2] != b"MZ":
            return result

        # 1. Signature scan for known protectors
        vmp_score = self._scan_vmprotect(data)
        themida_score = self._scan_themida(data)
        custom_score = self._scan_custom_vm(data)

        best = max(vmp_score, themida_score, custom_score)
        if best < self.dispatcher_threshold:
            return result

        result.vm_detected = True

        if vmp_score == best:
            result.vm_type = (
                ProtectionType.VMPROTECT_3 if self._is_vmp3(data)
                else ProtectionType.VMPROTECT_2
            )
            result.version = "3.x" if result.vm_type == ProtectionType.VMPROTECT_3 else "2.x"
        elif themida_score == best:
            result.vm_type = ProtectionType.THEMIDA
            result.version = "3.x"
        else:
            result.vm_type = ProtectionType.CUSTOM_VM

        result.confidence = best
        result.layers = self._detect_layers(data)
        return result

    def deep_analyze(self, data: bytes, target: Any = None) -> VMDiscoveryResult:
        """Full analysis — find dispatcher, handlers, bytecode."""
        result = self.detect(data, target)
        if not result.vm_detected:
            return result

        # Find dispatcher loop
        dispatcher = self._find_dispatcher(data, result.vm_type)
        if dispatcher:
            result.dispatcher_addr = dispatcher["addr"]
            result.details["dispatcher"] = dispatcher

        # Find handler table
        handlers = self._find_handlers(data, result.vm_type, dispatcher)
        result.handlers = handlers
        result.handler_table_addr = handlers[0].address if handlers else 0

        # Find bytecode region
        bc = self._find_bytecode(data, result.vm_type)
        result.bytecode_addr = bc.get("addr", 0)
        result.bytecode_size = bc.get("size", 0)

        logger.info(
            "Deep analysis: %s v%s, dispatcher=0x%x, %d handlers, bytecode=%d bytes",
            result.vm_type.name, result.version,
            result.dispatcher_addr, len(result.handlers),
            result.bytecode_size,
        )
        return result

    def _scan_vmprotect(self, data: bytes) -> float:
        """Heuristic score for VMProtect presence."""
        score = 0.0
        text = data[:min(len(data), 0x100000)]

        # Section names: .vmp0, .vmp1, .vmp2
        for name in [b".vmp0", b".vmp1", b".vmp2"]:
            if name in data[:0x1000]:
                score += 0.4

        # Import anti-debug APIs commonly wrapped by VMP
        for api in [b"IsDebuggerPresent", b"NtQueryInformationProcess",
                     b"GetTickCount", b"QueryPerformanceCounter"]:
            if api in text:
                score += 0.05

        # High entropy sections (virtualized code is high-entropy bytecode)
        entropy = self._section_entropy(data)
        if entropy > 7.2:
            score += 0.2

        # Dispatcher pattern: many indirect jumps (jmp [reg+...])
        indirect_jmps = text.count(b"\xFF\x24") + text.count(b"\xFF\x25")
        if indirect_jmps > 20:
            score += 0.15

        return min(score, 1.0)

    def _scan_themida(self, data: bytes) -> float:
        """Heuristic score for Themida/WinLicense."""
        score = 0.0

        for name in [b".themida", b".winlice", b".oreans"]:
            if name in data[:0x2000]:
                score += 0.5

        # pushfd + pushad pattern at VM entry
        text = data[:min(len(data), 0x100000)]
        entry_pattern = text.count(b"\x9C\x60")
        if entry_pattern > 3:
            score += 0.2

        if b"Oreans" in data or b"THEMIDA" in data:
            score += 0.3

        return min(score, 1.0)

    def _scan_custom_vm(self, data: bytes) -> float:
        """Heuristic for unknown/custom VM protectors."""
        score = 0.0
        text = data[:min(len(data), 0x100000)]

        # Large dispatcher loop indicators
        # Many xor/rol/ror (obfuscated opcode dispatch)
        xor_count = text.count(b"\x31") + text.count(b"\x33")
        if xor_count > 200:
            score += 0.2

        # Switch-like indirect jump tables
        indirect = text.count(b"\xFF\x24")
        if indirect > 10:
            score += 0.2

        # High ratio of computed jumps to direct jumps
        direct = text.count(b"\xE9") + text.count(b"\xEB")
        if direct > 0 and indirect / max(direct, 1) > 0.1:
            score += 0.2

        # Opaque predicates (jz addr; jnz addr where addr is same)
        opaque = 0
        for i in range(len(text) - 8):
            if text[i] == 0x74 and text[i + 2] == 0x75:
                if text[i + 1] == text[i + 3]:
                    opaque += 1
        if opaque > 5:
            score += 0.2

        return min(score, 1.0)

    def _is_vmp3(self, data: bytes) -> bool:
        """Distinguish VMP3 from VMP2."""
        # VMP3 uses .vmp0/.vmp1 section names, VMP2 uses .vmp0 only
        return b".vmp1" in data[:0x1000] or b".vmp2" in data[:0x1000]

    def _detect_layers(self, data: bytes) -> list[str]:
        """Detect multiple protection layers."""
        layers = []
        if b".vmp" in data[:0x2000]:
            layers.append("virtualization")
        if self._section_entropy(data) > 7.5:
            layers.append("packing")
        if b"IsDebuggerPresent" in data:
            layers.append("anti-debug")
        if b"GetTickCount" in data or b"rdtsc" in data.lower():
            layers.append("anti-timing")
        if b"VirtualProtect" in data:
            layers.append("dynamic-code")
        return layers

    def _find_dispatcher(
        self, data: bytes, vm_type: ProtectionType
    ) -> dict[str, Any] | None:
        """Locate the VM dispatcher loop."""
        text = data[:min(len(data), 0x200000)]

        # Look for the classic dispatcher pattern:
        # fetch opcode -> decode -> dispatch via jump table
        candidates: list[dict[str, Any]] = []

        for i in range(len(text) - 16):
            # movzx reg, byte ptr [reg] ; fetch opcode byte
            if text[i] == 0x0F and text[i + 1] == 0xB6:
                # followed within 32 bytes by jmp [reg*scale+base]
                window = text[i : i + 64]
                jmp_pos = window.find(b"\xFF\x24")
                if jmp_pos > 0:
                    candidates.append({
                        "addr": i,
                        "fetch_offset": 0,
                        "dispatch_offset": jmp_pos,
                        "score": 0.8,
                    })

        if candidates:
            best = max(candidates, key=lambda c: c["score"])
            return best
        return None

    def _find_handlers(
        self,
        data: bytes,
        vm_type: ProtectionType,
        dispatcher: dict[str, Any] | None,
    ) -> list[HandlerInfo]:
        """Extract handler table entries."""
        handlers: list[HandlerInfo] = []

        if not dispatcher:
            return handlers

        dispatch_addr = dispatcher["addr"]
        text = data[:min(len(data), 0x200000)]

        # Look for handler table (array of addresses near dispatcher)
        # Scan for a sequence of valid code addresses
        search_start = max(0, dispatch_addr - 0x1000)
        search_end = min(len(text), dispatch_addr + 0x2000)
        region = text[search_start:search_end]

        # Look for pointer-sized entries that point into the text segment
        handler_addrs: list[int] = []
        for off in range(0, len(region) - 8, 8):
            addr = struct.unpack_from("<Q", region, off)[0]
            # Valid text address heuristic
            if 0x1000 < addr < len(text) and addr != 0:
                handler_addrs.append(addr)
                if len(handler_addrs) >= 256:
                    break

        # Filter: consecutive valid entries = likely handler table
        if len(handler_addrs) >= self.min_handler_count:
            for idx, addr in enumerate(handler_addrs):
                handlers.append(HandlerInfo(
                    address=addr,
                    handler_type=f"handler_{idx:03d}",
                    opcode=idx,
                    semantics="unknown",
                    confidence=0.6,
                ))

        return handlers

    def _find_bytecode(
        self, data: bytes, vm_type: ProtectionType
    ) -> dict[str, Any]:
        """Locate the VM bytecode region."""
        # High entropy region that isn't the PE header
        best_offset = 0
        best_entropy = 0.0
        chunk_size = 4096

        for off in range(0x1000, min(len(data), 0x100000), chunk_size):
            chunk = data[off : off + chunk_size]
            if len(chunk) < chunk_size:
                break
            ent = self._chunk_entropy(chunk)
            if ent > best_entropy:
                best_entropy = ent
                best_offset = off

        if best_entropy > 7.0:
            # Expand to find contiguous high-entropy region
            start = best_offset
            end = best_offset + chunk_size
            while start > 0x1000:
                chunk = data[start - chunk_size : start]
                if self._chunk_entropy(chunk) < 6.5:
                    break
                start -= chunk_size
            while end < len(data):
                chunk = data[end : end + chunk_size]
                if len(chunk) < chunk_size or self._chunk_entropy(chunk) < 6.5:
                    break
                end += chunk_size

            return {"addr": start, "size": end - start, "entropy": best_entropy}

        return {}

    @staticmethod
    def _section_entropy(data: bytes) -> float:
        """Average entropy of the binary."""
        if len(data) < 256:
            return 0.0
        from collections import Counter
        import math
        sample = data[0x400 : min(len(data), 0x10000)]
        c = Counter(sample)
        total = len(sample)
        return -sum((n / total) * math.log2(n / total) for n in c.values() if n > 0)

    @staticmethod
    def _chunk_entropy(chunk: bytes) -> float:
        if not chunk:
            return 0.0
        from collections import Counter
        import math
        c = Counter(chunk)
        total = len(chunk)
        return -sum((n / total) * math.log2(n / total) for n in c.values() if n > 0)
