"""
Symbolic Execution Engine.

Z3-based path exploration with ML-weighted prioritization.
Integrates with taint tracking results to seed initial symbolic state.
Produces feasible execution paths and constraint solutions for devirtualization.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("meru.dragon.symbolic")


@dataclass
class SymbolicPath:
    path_id: int = 0
    constraints: list[str] = field(default_factory=list)
    feasible: bool = False
    solution: dict[str, int] = field(default_factory=dict)
    instructions: list[dict[str, Any]] = field(default_factory=list)
    depth: int = 0
    score: float = 0.0


@dataclass
class SymbolicResult:
    paths: list[dict[str, Any]] = field(default_factory=list)
    solved_count: int = 0
    timeout_count: int = 0
    total_constraints: int = 0


class ConstraintSolver:
    """Z3-based constraint solver wrapper."""

    def __init__(self) -> None:
        self._z3_available = False
        try:
            import z3  # noqa: F401
            self._z3_available = True
        except ImportError:
            pass

    def solve(self, constraints: list[Any]) -> dict[str, int] | None:
        if not self._z3_available or not constraints:
            return None

        import z3

        solver = z3.Solver()
        solver.set("timeout", 5000)

        variables: dict[str, z3.BitVecRef] = {}
        for constraint in constraints:
            if isinstance(constraint, str):
                parsed = self._parse_constraint(constraint, variables)
                if parsed is not None:
                    solver.add(parsed)

        if solver.check() == z3.sat:
            model = solver.model()
            result = {}
            for name, var in variables.items():
                val = model.evaluate(var)
                if val is not None:
                    try:
                        result[name] = val.as_long()
                    except Exception:
                        result[name] = 0
            return result
        return None

    def _parse_constraint(
        self, text: str, variables: dict[str, Any]
    ) -> Any:
        """Parse a simple constraint string into Z3 expression."""
        import z3

        text = text.strip()
        if not text:
            return None

        # Simple format: "var == value" or "var != value" or "var < value"
        for op_str, op_fn in [
            ("==", lambda a, b: a == b),
            ("!=", lambda a, b: a != b),
            ("<=", lambda a, b: z3.ULE(a, b)),
            (">=", lambda a, b: z3.UGE(a, b)),
            ("<", lambda a, b: z3.ULT(a, b)),
            (">", lambda a, b: z3.UGT(a, b)),
        ]:
            if op_str in text:
                parts = text.split(op_str, 1)
                if len(parts) == 2:
                    lhs = parts[0].strip()
                    rhs = parts[1].strip()

                    if lhs not in variables:
                        variables[lhs] = z3.BitVec(lhs, 64)

                    try:
                        rhs_val = int(rhs, 0)
                        return op_fn(variables[lhs], z3.BitVecVal(rhs_val, 64))
                    except ValueError:
                        if rhs not in variables:
                            variables[rhs] = z3.BitVec(rhs, 64)
                        return op_fn(variables[lhs], variables[rhs])
        return None


class PathPrioritizer:
    """ML-weighted path prioritization for exploration."""

    def __init__(self) -> None:
        self.weights = {
            "taint_density": 0.3,
            "branch_novelty": 0.25,
            "handler_coverage": 0.25,
            "depth_penalty": -0.1,
            "loop_penalty": -0.1,
        }

    def score(self, path: SymbolicPath, context: dict[str, Any]) -> float:
        s = 0.0
        taint_count = context.get("taint_count", 0)
        s += self.weights["taint_density"] * min(taint_count / 100.0, 1.0)
        if context.get("is_new_branch", False):
            s += self.weights["branch_novelty"]
        handler_cov = context.get("handler_coverage", 0.0)
        s += self.weights["handler_coverage"] * handler_cov
        s += self.weights["depth_penalty"] * min(path.depth / 1000.0, 1.0)
        if context.get("in_loop", False):
            s += self.weights["loop_penalty"]
        return max(0.0, min(1.0, s))


class SymbolicEngine:
    """
    Main symbolic execution engine. Explores VM execution paths
    using constraint solving and taint-guided prioritization.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.max_paths = self.config.get("max_paths", 256)
        self.max_depth = self.config.get("max_depth", 10000)
        self.timeout_ms = self.config.get("timeout_ms", 30000)
        self.solver = ConstraintSolver()
        self.prioritizer = PathPrioritizer()

    def explore(
        self,
        binary_data: bytes,
        taint_flows: list[dict[str, Any]],
        discovery: Any,
    ) -> SymbolicResult:
        """
        Explore execution paths through VM handlers guided by taint flows.

        Uses taint information to prioritize paths that touch tainted data
        (VM bytecode, decryption keys, handler dispatch values).
        """
        result = SymbolicResult()

        handlers = getattr(discovery, "handlers", [])
        if not handlers:
            return result

        # Build initial symbolic state from taint flows
        tainted_addrs = set()
        for flow in taint_flows:
            addr = flow.get("address", 0)
            if addr:
                tainted_addrs.add(addr)

        # Explore paths through handler chain
        path_id = 0
        explored: set[int] = set()

        for handler in handlers:
            if path_id >= self.max_paths:
                break

            addr = handler.address
            if addr in explored or addr >= len(binary_data) - 16:
                continue
            explored.add(addr)

            path = self._explore_handler(
                binary_data, addr, handler.opcode, tainted_addrs, path_id
            )
            if path:
                path_dict = {
                    "path_id": path.path_id,
                    "handler_idx": handler.opcode,
                    "handler_addr": addr,
                    "feasible": path.feasible,
                    "depth": path.depth,
                    "score": path.score,
                    "constraints_count": len(path.constraints),
                    "solution": path.solution,
                }
                result.paths.append(path_dict)
                result.total_constraints += len(path.constraints)

                if path.feasible:
                    result.solved_count += 1
                elif path.depth >= self.max_depth:
                    result.timeout_count += 1

            path_id += 1

        logger.info(
            "Symbolic exploration: %d paths, %d solved, %d timeout, %d total constraints",
            len(result.paths), result.solved_count,
            result.timeout_count, result.total_constraints,
        )
        return result

    def _explore_handler(
        self,
        binary_data: bytes,
        start_addr: int,
        handler_idx: int,
        tainted_addrs: set[int],
        path_id: int,
    ) -> SymbolicPath | None:
        """Explore one handler symbolically."""
        path = SymbolicPath(path_id=path_id)
        addr = start_addr
        visited: set[int] = set()

        while path.depth < self.max_depth:
            if addr in visited:
                break
            visited.add(addr)

            if addr >= len(binary_data) - 1:
                break

            byte = binary_data[addr]

            # Track branch constraints
            if 0x70 <= byte <= 0x7F:  # Jcc short
                offset = binary_data[addr + 1]
                if offset > 127:
                    offset -= 256
                target = addr + 2 + offset
                fallthrough = addr + 2

                constraint_true = f"branch_{addr:#x} == 1"
                constraint_false = f"branch_{addr:#x} == 0"

                # Prioritize tainted branches
                is_tainted = addr in tainted_addrs
                ctx = {
                    "taint_count": 1 if is_tainted else 0,
                    "is_new_branch": target not in visited,
                    "handler_coverage": len(visited) / max(self.max_depth, 1),
                    "in_loop": target < addr,
                }
                score = self.prioritizer.score(path, ctx)

                if score > 0.3 and target not in visited:
                    path.constraints.append(constraint_true)
                    addr = target
                else:
                    path.constraints.append(constraint_false)
                    addr = fallthrough

            elif byte == 0xC3:  # ret
                break
            elif byte == 0xE9:  # jmp rel32
                if addr + 5 <= len(binary_data):
                    import struct
                    offset = struct.unpack_from("<i", binary_data, addr + 1)[0]
                    addr = addr + 5 + offset
                else:
                    break
            elif byte == 0xEB:  # jmp rel8
                offset = binary_data[addr + 1]
                if offset > 127:
                    offset -= 256
                addr = addr + 2 + offset
            else:
                # Linear execution: advance by estimated instruction length
                addr += self._estimate_insn_len(binary_data, addr)

            path.depth += 1

        # Try to solve accumulated constraints
        if path.constraints:
            solution = self.solver.solve(path.constraints)
            if solution is not None:
                path.feasible = True
                path.solution = solution
            else:
                path.feasible = False

        path.score = self.prioritizer.score(path, {
            "taint_count": len(tainted_addrs),
            "handler_coverage": path.depth / max(self.max_depth, 1),
        })

        return path

    @staticmethod
    def _estimate_insn_len(data: bytes, addr: int) -> int:
        """Rough x86-64 instruction length estimation."""
        if addr >= len(data):
            return 1
        b = data[addr]
        # REX prefix
        if 0x40 <= b <= 0x4F and addr + 1 < len(data):
            b = data[addr + 1]
            base = 2
        else:
            base = 1

        # Common lengths
        if b in (0x90, 0xCC, 0xC3, 0xCB, 0xF4):
            return base
        if 0x50 <= b <= 0x5F:
            return base
        if b in (0xE8, 0xE9):
            return base + 4
        if b in (0xEB,) or 0x70 <= b <= 0x7F:
            return base + 1
        if b == 0x0F:
            return base + 2
        return base + 1
