# MeruDevTools disassembler plugins

These plugins are **assistants to the main orchestrator**, not standalone tools.
They push the current binary / selected function to the MeruDevTools dragon
REST API (`engines/dragon/api`), receive the automated analysis result
(protection profile, VM handlers, devirtualized IR, verdict), and render it
inside the host disassembler. Human involvement stays minimal: open the file,
run the plugin action, review the annotations the orchestrator produced.

| Plugin | Host | Language | Entry |
|--------|------|----------|-------|
| `ghidra/` | Ghidra | Java | `MeruDevToolsPlugin.java` |
| `idapro/` | IDA Pro | Python | `meru_ida.py` |
| `binaryninja/` | Binary Ninja | Python | `meru_binja.py` |

All three talk to the same endpoint (default `http://127.0.0.1:8765`):

```
POST /analyze        { "path": "<file>", "auto": true }  -> AnalysisResult
GET  /result/{id}                                        -> AnalysisResult
```

The endpoint is configurable via the `MERU_API_URL` environment variable.
