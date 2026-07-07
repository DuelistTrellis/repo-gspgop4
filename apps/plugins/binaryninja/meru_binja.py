"""MeruDevTools Binary Ninja plugin.

Registers a "MeruDevTools: Auto-Analyze" command that sends the current
BinaryView's file to the MeruDevTools orchestrator and annotates the view
with the automated result (protection profile, VM handlers, verdict).

Install: copy this file into the Binary Ninja `plugins/` directory.
"""

from __future__ import annotations

import json
import os
import urllib.request

try:
    from binaryninja import BinaryView, PluginCommand, log_info, log_warn
except ImportError:  # allow lint/import outside Binary Ninja
    BinaryView = object  # type: ignore[assignment,misc]
    PluginCommand = None
    def log_info(msg: str) -> None:  # type: ignore[misc]
        print(msg)
    def log_warn(msg: str) -> None:  # type: ignore[misc]
        print(msg)

API_URL = os.environ.get("MERU_API_URL", "http://127.0.0.1:8765")


def _post(endpoint: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{API_URL}{endpoint}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read().decode("utf-8"))


def analyze(bv: "BinaryView") -> None:
    path = getattr(bv, "file", None)
    filename = getattr(path, "filename", None) if path else None
    if not filename:
        log_warn("MeruDevTools: no backing file for this view")
        return
    try:
        result = _post("/analyze", {"path": filename, "auto": True})
    except Exception as exc:  # noqa: BLE001
        log_warn(f"MeruDevTools error: {exc}")
        return

    profile = result.get("protection", {})
    verdict = result.get("verdict", {})
    log_info(
        f"MeruDevTools: {profile.get('type', 'unknown')} "
        f"v{profile.get('version', '?')} "
        f"conf={profile.get('confidence', 0):.2f} "
        f"threat={verdict.get('threat_level', 'unknown')}"
    )

    for handler in result.get("vm_handlers", []):
        va = handler.get("va")
        name = handler.get("name", "vm_handler")
        if va is not None and hasattr(bv, "set_comment_at"):
            bv.set_comment_at(va, f"[Meru] {name}")


if PluginCommand is not None:
    PluginCommand.register(
        "MeruDevTools\\Auto-Analyze",
        "Analyze this binary via the MeruDevTools orchestrator",
        analyze,
    )
