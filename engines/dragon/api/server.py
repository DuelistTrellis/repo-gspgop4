"""
Dragon REST API — FastAPI server for remote analysis.

Endpoints:
  POST /analyze         — submit binary for full analysis
  GET  /status/{id}     — check analysis status
  GET  /result/{id}     — get analysis result
  GET  /health          — server health check
  GET  /engines         — list available engines

This is how IDA/Ghidra/Binary Ninja plugins communicate with MeruDevTools.
The GUI can also use this API for async analysis.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger("meru.dragon.api")

# Lazy imports — only loaded if FastAPI is available
_app = None


def create_app() -> Any:
    """Create the FastAPI application."""
    try:
        from fastapi import FastAPI, UploadFile, File, HTTPException
        from fastapi.responses import JSONResponse
    except ImportError:
        logger.warning("FastAPI not installed. Install with: pip install meru-dragon[api]")
        return None

    app = FastAPI(
        title="MeruDevTools Dragon API",
        version="2.0.0",
        description="Unified VM analysis API — auto-detect, analyze, devirtualize",
    )

    # In-memory job store (production would use Redis/DB)
    jobs: dict[str, dict[str, Any]] = {}

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": "2.0.0"}

    @app.get("/engines")
    async def list_engines() -> dict[str, list[str]]:
        return {
            "engines": [
                "vm_discovery", "taint_tracking", "symbolic_execution",
                "pattern_analysis", "ml_classifier", "anti_evasion",
            ]
        }

    @app.post("/analyze")
    async def analyze(file: UploadFile = File(...)) -> dict[str, str]:
        job_id = str(uuid.uuid4())
        content = await file.read()

        # Save to temp
        tmp_path = Path(f"/tmp/meru_analysis_{job_id}")
        tmp_path.write_bytes(content)

        jobs[job_id] = {
            "status": "running",
            "target": file.filename or "unknown",
            "path": str(tmp_path),
            "result": None,
        }

        # Run analysis in background
        import asyncio
        asyncio.create_task(_run_analysis(job_id, tmp_path, jobs))

        return {"job_id": job_id, "status": "submitted"}

    @app.get("/status/{job_id}")
    async def status(job_id: str) -> dict[str, Any]:
        if job_id not in jobs:
            raise HTTPException(status_code=404, detail="Job not found")
        return {"job_id": job_id, "status": jobs[job_id]["status"]}

    @app.get("/result/{job_id}")
    async def result(job_id: str) -> Any:
        if job_id not in jobs:
            raise HTTPException(status_code=404, detail="Job not found")
        job = jobs[job_id]
        if job["status"] != "completed":
            return {"job_id": job_id, "status": job["status"], "result": None}
        return JSONResponse(content=job["result"])

    return app


async def _run_analysis(
    job_id: str, target: Path, jobs: dict[str, dict[str, Any]]
) -> None:
    """Run Dragon analysis in background."""
    try:
        from engines.dragon.orchestrator import DragonOrchestrator

        orch = DragonOrchestrator()
        result = orch.analyze(target)
        jobs[job_id]["status"] = "completed"
        jobs[job_id]["result"] = result._to_dict()
    except Exception as exc:
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["result"] = {"error": str(exc)}
    finally:
        # Cleanup temp file
        try:
            target.unlink(missing_ok=True)
        except Exception:
            pass


def run_server(host: str = "0.0.0.0", port: int = 8742) -> None:
    """Start the API server."""
    app = create_app()
    if app is None:
        print("ERROR: FastAPI not available. Install: pip install meru-dragon[api]")
        return
    import uvicorn
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    run_server()
