"""MeruDevTools IDA Pro plugin.

Sends the current database's input file to the MeruDevTools orchestrator,
then annotates the IDA database with the automated analysis result
(protection profile, detected VM handlers, verdict). Assists the main
tool — the orchestrator does the analysis; IDA just visualizes it.

Install: copy this file into the IDA `plugins/` directory.
Run: Edit > Plugins > MeruDevTools, or press Ctrl-Shift-M.
"""

from __future__ import annotations

import json
import os
import urllib.request

try:
    import idaapi
    import idc
    import ida_kernwin
except ImportError:  # allows import/lint outside IDA
    idaapi = None
    idc = None
    ida_kernwin = None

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


def analyze_current() -> dict:
    """Push the current input file to the orchestrator and return the result."""
    path = idc.get_input_file_path() if idc else ""
    if not path:
        raise RuntimeError("no input file in database")
    return _post("/analyze", {"path": path, "auto": True})


def _annotate(result: dict) -> None:
    profile = result.get("protection", {})
    verdict = result.get("verdict", {})
    summary = (
        f"MeruDevTools: {profile.get('type', 'unknown')} "
        f"v{profile.get('version', '?')} "
        f"conf={profile.get('confidence', 0):.2f} "
        f"threat={verdict.get('threat_level', 'unknown')}"
    )
    if ida_kernwin:
        ida_kernwin.msg(summary + "\n")
    # Mark detected VM handlers with repeatable comments.
    for handler in result.get("vm_handlers", []):
        ea = handler.get("va")
        name = handler.get("name", "vm_handler")
        if ea and idc:
            idc.set_cmt(ea, f"[Meru] {name}", 1)


if idaapi is not None:

    class MeruPlugin(idaapi.plugin_t):
        flags = idaapi.PLUGIN_KEEP
        comment = "MeruDevTools automated deobfuscation assistant"
        help = "Analyze current file via MeruDevTools orchestrator"
        wanted_name = "MeruDevTools"
        wanted_hotkey = "Ctrl-Shift-M"

        def init(self):
            return idaapi.PLUGIN_OK

        def run(self, _arg):
            try:
                result = analyze_current()
                _annotate(result)
            except Exception as exc:  # noqa: BLE001 - surface to IDA console
                ida_kernwin.warning(f"MeruDevTools error: {exc}")

        def term(self):
            pass

    def PLUGIN_ENTRY():  # noqa: N802 - IDA API contract
        return MeruPlugin()
