"""
ML Classification Engine — scikit-learn/PyTorch handler classifier.

Classifies VM handlers by extracting features from bytecode and using
trained models (or heuristic fallback when models aren't available).
Supports ensemble prediction combining multiple classifiers.
"""

from __future__ import annotations

import logging
import math
from collections import Counter
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("meru.dragon.ml")

HANDLER_CLASSES = [
    "arithmetic", "memory", "bitwise", "stack", "control",
    "comparison", "conversion", "string", "crypto", "unknown",
]


@dataclass
class FeatureVector:
    opcode_histogram: list[float]
    entropy: float = 0.0
    length: int = 0
    unique_bytes: int = 0
    xor_count: int = 0
    shift_count: int = 0
    call_count: int = 0
    branch_count: int = 0
    memory_access_count: int = 0
    stack_ops_count: int = 0
    arithmetic_ops_count: int = 0

    def to_list(self) -> list[float]:
        return (
            self.opcode_histogram
            + [
                self.entropy,
                float(self.length),
                float(self.unique_bytes),
                float(self.xor_count),
                float(self.shift_count),
                float(self.call_count),
                float(self.branch_count),
                float(self.memory_access_count),
                float(self.stack_ops_count),
                float(self.arithmetic_ops_count),
            ]
        )


class FeatureExtractor:
    """Extract numerical features from handler bytecode."""

    @staticmethod
    def extract(handler_bytes: bytes) -> FeatureVector:
        if not handler_bytes:
            return FeatureVector(opcode_histogram=[0.0] * 16)

        # 16-bin histogram of byte values (coarse opcode distribution)
        histogram = [0.0] * 16
        for b in handler_bytes:
            histogram[b >> 4] += 1
        total = len(handler_bytes)
        histogram = [h / total for h in histogram]

        # Entropy
        c = Counter(handler_bytes)
        entropy = -sum(
            (n / total) * math.log2(n / total) for n in c.values() if n > 0
        )

        # Specific opcode counts
        xor_count = sum(1 for b in handler_bytes if b in (0x31, 0x33, 0x35))
        shift_count = sum(1 for b in handler_bytes if b in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3))
        call_count = sum(1 for b in handler_bytes if b == 0xE8)
        branch_count = sum(1 for b in handler_bytes if 0x70 <= b <= 0x7F or b in (0xE9, 0xEB))
        memory_count = sum(1 for b in handler_bytes if b in (0x89, 0x8B, 0x8A, 0x88, 0x8D))
        stack_count = sum(1 for b in handler_bytes if 0x50 <= b <= 0x5F)
        arith_count = sum(1 for b in handler_bytes if b in (0x01, 0x03, 0x29, 0x2B, 0xF7))

        return FeatureVector(
            opcode_histogram=histogram,
            entropy=entropy,
            length=len(handler_bytes),
            unique_bytes=len(c),
            xor_count=xor_count,
            shift_count=shift_count,
            call_count=call_count,
            branch_count=branch_count,
            memory_access_count=memory_count,
            stack_ops_count=stack_count,
            arithmetic_ops_count=arith_count,
        )


class MLClassifier:
    """
    Handler classifier using ML models (scikit-learn) or heuristic fallback.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.extractor = FeatureExtractor()
        self._sklearn_available = False
        self._model = None

        try:
            import sklearn  # noqa: F401
            self._sklearn_available = True
            self._try_load_model()
        except ImportError:
            pass

    def _try_load_model(self) -> None:
        """Try to load pretrained model from data/models/pretrained/."""
        from pathlib import Path
        model_path = (
            Path(__file__).parent.parent.parent.parent
            / "data" / "models" / "pretrained" / "handler_classifier.pkl"
        )
        if model_path.exists():
            try:
                import joblib
                self._model = joblib.load(model_path)
                logger.info("Loaded pretrained handler classifier from %s", model_path)
            except Exception as exc:
                logger.warning("Failed to load model: %s", exc)

    def classify_handlers(
        self, handlers: list[Any]
    ) -> dict[str, float]:
        """Classify handlers and return aggregate scores per class."""
        class_counts: dict[str, int] = {c: 0 for c in HANDLER_CLASSES}
        total = 0

        for handler in handlers:
            handler_bytes = getattr(handler, "bytecode", b"")
            if not handler_bytes and hasattr(handler, "address"):
                # Use opcode as a proxy feature
                cls = self._classify_by_opcode(handler.opcode)
            elif handler_bytes:
                cls = self._classify_bytes(handler_bytes)
            else:
                cls = "unknown"

            class_counts[cls] = class_counts.get(cls, 0) + 1
            total += 1

        if total == 0:
            return {}

        return {cls: count / total for cls, count in class_counts.items() if count > 0}

    def _classify_bytes(self, handler_bytes: bytes) -> str:
        """Classify a single handler from its bytecode."""
        if self._model is not None:
            features = self.extractor.extract(handler_bytes)
            try:
                prediction = self._model.predict([features.to_list()])
                return str(prediction[0])
            except Exception:
                pass

        return self._heuristic_classify(handler_bytes)

    @staticmethod
    def _heuristic_classify(handler_bytes: bytes) -> str:
        """Heuristic fallback classification."""
        if not handler_bytes:
            return "unknown"

        b = handler_bytes[0]

        if b in (0x01, 0x03, 0x29, 0x2B, 0x69, 0x6B, 0xF7):
            return "arithmetic"
        if b in (0x89, 0x8B, 0x8A, 0x88, 0x8D, 0xC7, 0xA1, 0xA3):
            return "memory"
        if b in (0x31, 0x33, 0x21, 0x23, 0x09, 0x0B, 0xF7):
            return "bitwise"
        if 0x50 <= b <= 0x5F:
            return "stack"
        if b in (0xE8, 0xE9, 0xEB, 0xC3, 0xFF) or 0x70 <= b <= 0x7F:
            return "control"
        if b in (0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D):
            return "comparison"
        if b in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            return "bitwise"
        if b == 0x0F:
            if len(handler_bytes) > 1:
                b2 = handler_bytes[1]
                if b2 in (0xB6, 0xB7, 0xBE, 0xBF):
                    return "conversion"
                if 0x80 <= b2 <= 0x8F:
                    return "control"
            return "unknown"

        return "unknown"

    @staticmethod
    def _classify_by_opcode(opcode: int) -> str:
        """Rough classification by VM opcode index (positional heuristic)."""
        # Many VMs organize handlers roughly: arithmetic, memory, stack, control
        if opcode < 8:
            return "arithmetic"
        if opcode < 16:
            return "memory"
        if opcode < 24:
            return "bitwise"
        if opcode < 32:
            return "stack"
        if opcode < 40:
            return "control"
        return "unknown"

    def train(
        self,
        training_data: list[tuple[bytes, str]],
        save_path: str | None = None,
    ) -> float:
        """
        Train a new classifier on labeled handler data.
        Returns accuracy on a holdout split.
        """
        if not self._sklearn_available:
            logger.warning("scikit-learn not available, cannot train")
            return 0.0

        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
        import joblib

        features = []
        labels = []
        for handler_bytes, label in training_data:
            fv = self.extractor.extract(handler_bytes)
            features.append(fv.to_list())
            labels.append(label)

        if len(features) < 10:
            logger.warning("Not enough training data (%d samples)", len(features))
            return 0.0

        x_train, x_test, y_train, y_test = train_test_split(
            features, labels, test_size=0.2, random_state=42
        )

        model = RandomForestClassifier(
            n_estimators=100, max_depth=10, random_state=42, n_jobs=-1
        )
        model.fit(x_train, y_train)
        accuracy = model.score(x_test, y_test)

        self._model = model
        logger.info("Trained handler classifier: accuracy=%.3f", accuracy)

        if save_path:
            joblib.dump(model, save_path)
            logger.info("Saved model to %s", save_path)

        return accuracy
