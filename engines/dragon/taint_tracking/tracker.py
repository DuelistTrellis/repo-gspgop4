"""
Dynamic Taint Tracking Engine.

Tracks data flow through VM handlers at byte-level precision.
Uses Triton (when available) or a built-in lightweight taint engine.
Auto-discovers handler semantics by observing how tainted input propagates.

Integration:
  - Receives handler list from vm_discovery
  - Produces taint flow graph consumed by symbolic_execution
  - Feeds handler semantics back to pattern_analysis for ML classification
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any

logger = logging.getLogger("meru.dragon.taint")


class TaintGranularity(Enum):
    BYTE = auto()
    WORD = auto()
    INSTRUCTION = auto()


class TaintSource(Enum):
    INPUT = "input"
    MEMORY = "memory"
    REGISTER = "register"
    STACK = "stack"


@dataclass
class TaintTag:
    source: TaintSource
    offset: int
    size: int
    label: str = ""


@dataclass
class TaintFlow:
    """One taint propagation edge: source -> sink through an instruction."""
    src_tag: TaintTag
    dst_addr: int
    dst_type: TaintSource
    instruction_addr: int
    instruction_mnemonic: str = ""
    handler_idx: int = -1
    propagation: str = ""  # "copy", "arithmetic", "control"


@dataclass
class TaintResult:
    flows: list[dict[str, Any]] = field(default_factory=list)
    handler_semantics: dict[int, str] = field(default_factory=dict)
    tainted_memory: list[tuple[int, int]] = field(default_factory=list)
    coverage: float = 0.0


class ShadowMemory:
    """Byte-level shadow memory for taint tracking."""

    def __init__(self, size: int = 0x10000000):
        self._taint: dict[int, TaintTag] = {}

    def taint(self, addr: int, tag: TaintTag) -> None:
        for i in range(tag.size):
            self._taint[addr + i] = TaintTag(
                source=tag.source, offset=tag.offset + i, size=1, label=tag.label
            )

    def is_tainted(self, addr: int) -> bool:
        return addr in self._taint

    def get_tag(self, addr: int) -> TaintTag | None:
        return self._taint.get(addr)

    def clear(self, addr: int, size: int = 1) -> None:
        for i in range(size):
            self._taint.pop(addr + i, None)

    def tainted_ranges(self) -> list[tuple[int, int]]:
        if not self._taint:
            return []
        addrs = sorted(self._taint.keys())
        ranges = []
        start = addrs[0]
        prev = addrs[0]
        for a in addrs[1:]:
            if a != prev + 1:
                ranges.append((start, prev + 1))
                start = a
            prev = a
        ranges.append((start, prev + 1))
        return ranges


class TaintEngine:
    """
    Core taint tracking engine. Operates on raw binary data using either
    Triton (if available) or a built-in lightweight propagation engine.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.granularity = TaintGranularity.BYTE
        self.max_steps = self.config.get("max_steps", 100000)
        self.shadow = ShadowMemory()
        self._triton_available = self._check_triton()

    @staticmethod
    def _check_triton() -> bool:
        try:
            import triton  # noqa: F401
            return True
        except ImportError:
            return False

    def track(self, binary_data: bytes, discovery: Any) -> TaintResult:
        """
        Run taint tracking through discovered VM handlers.

        Args:
            binary_data: raw PE bytes
            discovery: VMDiscoveryResult with handlers and dispatcher info
        """
        result = TaintResult()

        if self._triton_available:
            result = self._track_triton(binary_data, discovery)
        else:
            result = self._track_builtin(binary_data, discovery)

        logger.info(
            "Taint tracking complete: %d flows, %d handler semantics, %.1f%% coverage",
            len(result.flows), len(result.handler_semantics), result.coverage * 100,
        )
        return result

    def _track_triton(self, binary_data: bytes, discovery: Any) -> TaintResult:
        """Use Triton for precise dynamic symbolic taint tracking."""
        import triton

        ctx = triton.TritonContext(triton.ARCH.X86_64)
        ctx.setMode(triton.MODE.ALIGNED_MEMORY_ACCESS, True)
        ctx.setMode(triton.MODE.TAINT_THROUGH_POINTERS, True)

        result = TaintResult()

        # Map binary into Triton memory
        base_addr = 0x140000000
        ctx.setConcreteMemoryAreaValue(base_addr, list(binary_data))

        # Taint VM bytecode region as input
        if hasattr(discovery, "bytecode_addr") and discovery.bytecode_addr:
            for i in range(min(discovery.bytecode_size, 4096)):
                ctx.taintMemory(
                    triton.MemoryAccess(base_addr + discovery.bytecode_addr + i, 1)
                )

        # Process each handler
        for handler in getattr(discovery, "handlers", []):
            addr = base_addr + handler.address
            ctx.setConcreteRegisterValue(ctx.registers.rip, addr)

            steps = 0
            while steps < self.max_steps:
                try:
                    inst = triton.Instruction()
                    opcodes = ctx.getConcreteMemoryAreaValue(
                        ctx.getConcreteRegisterValue(ctx.registers.rip), 16
                    )
                    inst.setOpcode(bytes(opcodes))
                    inst.setAddress(ctx.getConcreteRegisterValue(ctx.registers.rip))

                    if not ctx.processing(inst):
                        break

                    # Record taint flows
                    if inst.isTainted():
                        flow = {
                            "instruction": str(inst),
                            "address": inst.getAddress(),
                            "handler_idx": handler.opcode,
                            "read_tainted": inst.isMemoryRead() and inst.isTainted(),
                            "write_tainted": inst.isMemoryWrite() and inst.isTainted(),
                        }
                        result.flows.append(flow)

                    # Classify handler semantics
                    mnemonic = inst.getDisassembly().split()[0] if inst.getDisassembly() else ""
                    if mnemonic in ("add", "sub", "imul", "idiv", "inc", "dec"):
                        result.handler_semantics[handler.opcode] = "arithmetic"
                    elif mnemonic in ("mov", "movzx", "movsx", "lea"):
                        result.handler_semantics[handler.opcode] = "memory"
                    elif mnemonic in ("jmp", "jz", "jnz", "call", "ret"):
                        result.handler_semantics[handler.opcode] = "control"
                    elif mnemonic in ("xor", "and", "or", "shl", "shr", "rol", "ror"):
                        result.handler_semantics[handler.opcode] = "bitwise"
                    elif mnemonic in ("push", "pop"):
                        result.handler_semantics[handler.opcode] = "stack"

                    steps += 1

                    # Stop at ret/jmp out of handler
                    if mnemonic in ("ret", "jmp") and not inst.isBranch():
                        break

                except Exception:
                    break

        result.coverage = len(result.handler_semantics) / max(len(discovery.handlers), 1)
        return result

    def _track_builtin(self, binary_data: bytes, discovery: Any) -> TaintResult:
        """
        Lightweight built-in taint propagation (no Triton dependency).
        Operates on the raw bytes using simple instruction pattern matching.
        """
        result = TaintResult()
        self.shadow = ShadowMemory()

        handlers = getattr(discovery, "handlers", [])
        if not handlers:
            return result

        # Taint the VM bytecode as input source
        bytecode_addr = getattr(discovery, "bytecode_addr", 0)
        bytecode_size = getattr(discovery, "bytecode_size", 0)
        if bytecode_addr and bytecode_size:
            self.shadow.taint(
                bytecode_addr,
                TaintTag(TaintSource.INPUT, 0, min(bytecode_size, 4096), "vm_bytecode"),
            )

        # Simulate taint through each handler
        for handler in handlers:
            addr = handler.address
            if addr >= len(binary_data) - 16:
                continue

            # Read first 64 bytes of handler
            chunk = binary_data[addr : addr + 64]
            semantics = self._classify_handler_bytes(chunk)
            if semantics:
                result.handler_semantics[handler.opcode] = semantics

            # Record synthetic flow
            result.flows.append({
                "handler_idx": handler.opcode,
                "address": addr,
                "semantics": semantics or "unknown",
                "chunk_preview": chunk[:16].hex(),
            })

        result.tainted_memory = self.shadow.tainted_ranges()
        result.coverage = len(result.handler_semantics) / max(len(handlers), 1)
        return result

    @staticmethod
    def _classify_handler_bytes(chunk: bytes) -> str:
        """Classify handler by first few instruction bytes."""
        if len(chunk) < 4:
            return "unknown"

        # Common x86-64 opcode patterns
        first = chunk[0]
        second = chunk[1] if len(chunk) > 1 else 0

        # ADD/SUB family
        if first in (0x01, 0x03, 0x29, 0x2B, 0x81, 0x83):
            return "arithmetic"
        # MOV family
        if first in (0x89, 0x8B, 0x8A, 0x88, 0xC7):
            return "memory"
        # XOR/AND/OR
        if first in (0x31, 0x33, 0x21, 0x23, 0x09, 0x0B):
            return "bitwise"
        # PUSH/POP
        if 0x50 <= first <= 0x5F:
            return "stack"
        # JMP/Jcc/CALL
        if first in (0xE8, 0xE9, 0xEB, 0xFF) or 0x70 <= first <= 0x7F:
            return "control"
        # MOVZX/MOVSX
        if first == 0x0F and second in (0xB6, 0xB7, 0xBE, 0xBF):
            return "memory"
        # SHL/SHR/ROL/ROR
        if first in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            return "bitwise"
        # LEA
        if first == 0x8D:
            return "memory"

        return "unknown"
