import base64
import io
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks, File, Form, UploadFile, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from instance_manager import InstanceManager
from config import settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("orchestrator")

manager     = InstanceManager()
scan_history: list = []

# Buffer pour l'upload chunked : {download_id: {chunks: [], total: N, filename, url}}
chunk_buffers: dict = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Orchestrateur demarré.")
    yield
    manager.destroy_all()


app = FastAPI(title="SecureDownload Orchestrator", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Modèles ───────────────────────────────────────────────────────────────────

class UploadPayload(BaseModel):
    filename: str
    data: str
    url: str = ""
    download_id: str = ""


class ConfigPayload(BaseModel):
    vt_api_key:       str = ""
    ha_api_key:       str = ""
    domain_whitelist: str = ""


# ── Helpers ───────────────────────────────────────────────────────────────────

def record_history(download_id: str, filename: str, url: str):
    report = manager.get_report(download_id)
    if report and report.get("verdict"):
        scan_history.insert(0, {
            "download_id": download_id,
            "filename":    filename,
            "url":         url,
            "verdict":     report.get("verdict", "UNKNOWN"),
            "score":       report.get("score", 0),
            "size_bytes":  report.get("size_bytes", 0),
            "file_type":   report.get("file_type", ""),
            "scanned_at":  time.strftime("%Y-%m-%d %H:%M:%S"),
        })
        if len(scan_history) > 200:
            scan_history.pop()


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "version": "2.0.0"}


@app.get("/config")
def get_config():
    return {
        "vt_api_key_set":    bool(settings.VT_API_KEY),
        "ha_api_key_set":    bool(settings.HA_API_KEY),
        "domain_whitelist":  settings.DOMAIN_WHITELIST,
        "max_file_size_mb":  settings.MAX_FILE_SIZE // (1024 * 1024),
        "container_timeout": settings.CONTAINER_TIMEOUT,
    }


@app.post("/config")
def set_config(payload: ConfigPayload):
    if payload.vt_api_key:
        settings.VT_API_KEY = payload.vt_api_key
    if payload.ha_api_key:
        settings.HA_API_KEY = payload.ha_api_key
    if payload.domain_whitelist is not None:
        settings.DOMAIN_WHITELIST = [
            d.strip() for d in payload.domain_whitelist.split(",") if d.strip()
        ]
    return {"status": "ok"}


@app.post("/upload")
async def upload_file(payload: UploadPayload, background_tasks: BackgroundTasks):
    """Upload base64 — fichiers <= 5 MB"""
    download_id = payload.download_id or str(uuid.uuid4())
    logger.info(f"[{download_id}] Upload base64: {payload.filename} ({len(payload.data)} chars)")

    try:
        file_bytes = base64.b64decode(payload.data)
        manager.create_instance(download_id, file_bytes=file_bytes)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    def scan_and_record():
        manager.run_scan_from_bytes(download_id, file_bytes, payload.filename, payload.url)
        record_history(download_id, payload.filename, payload.url)

    background_tasks.add_task(scan_and_record)
    return {"download_id": download_id, "status": "scanning"}


@app.post("/upload/chunk")
async def upload_chunk(
    background_tasks: BackgroundTasks,
    file:         UploadFile = File(...),
    download_id:  str = Form(...),
    filename:     str = Form(...),
    url:          str = Form(""),
    chunk_index:  int = Form(...),
    total_chunks: int = Form(...),
    is_last:      str = Form("false"),
):
    """Upload binaire par chunks — gros fichiers > 5 MB"""
    chunk_data = await file.read()

    if download_id not in chunk_buffers:
        chunk_buffers[download_id] = {
            "chunks":   [None] * total_chunks,
            "total":    total_chunks,
            "filename": filename,
            "url":      url,
            "received": 0,
        }
        manager.create_instance(download_id)
        logger.info(f"[{download_id}] Upload chunked démarré: {filename} ({total_chunks} chunks)")

    buf = chunk_buffers[download_id]
    buf["chunks"][chunk_index] = chunk_data
    buf["received"] += 1

    logger.info(f"[{download_id}] Chunk {chunk_index+1}/{total_chunks} reçu ({len(chunk_data)} bytes)")

    if is_last.lower() == "true" or buf["received"] == total_chunks:
        # Assembler tous les chunks
        file_bytes = b"".join(c for c in buf["chunks"] if c is not None)
        fname = buf["filename"]
        furl  = buf["url"]
        del chunk_buffers[download_id]

        logger.info(f"[{download_id}] Assemblage complet: {len(file_bytes)} bytes")

        # Stocker les bytes dans l'instance
        with manager._lock:
            if download_id in manager.instances:
                manager.instances[download_id]["file_bytes"] = file_bytes

        def scan_and_record():
            manager.run_scan_from_bytes(download_id, file_bytes, fname, furl)
            record_history(download_id, fname, furl)

        background_tasks.add_task(scan_and_record)

    return {"download_id": download_id, "status": "chunk_received", "chunk": chunk_index}


@app.get("/status/{download_id}")
def get_status(download_id: str):
    return manager.get_status(download_id)


@app.get("/report/{download_id}")
def get_report(download_id: str):
    status = manager.get_status(download_id)
    if status.get("status") == "unknown":
        raise HTTPException(status_code=404, detail="Instance introuvable")

    current = status.get("status", "pending")
    labels = {
        "created":     "Creation du sandbox...",
        "downloading": "Reception du fichier...",
        "scanning":    "Analyse locale (ClamAV - YARA - PE - PDF - macros)...",
        "cti_lookup":  "Requetes CTI (VirusTotal - MalwareBazaar - HybridAnalysis)...",
        "done":        "Termine",
        "error":       "Erreur",
    }

    if current == "error":
        return {"ready": False, "status": "error", "error": status.get("error", "Erreur inconnue")}

    if current != "done":
        return {"ready": False, "status": current, "label": labels.get(current, current)}

    raw = manager.get_report(download_id)
    if not raw or "verdict" not in raw:
        return {"ready": False, "status": "processing"}
    return {"ready": True, "report": raw}


@app.get("/download/{download_id}")
def download_file_endpoint(download_id: str):
    instance = manager.get_instance(download_id)
    if not instance:
        raise HTTPException(status_code=404, detail="Instance introuvable")
    if instance.get("status") != "done":
        raise HTTPException(status_code=400, detail="Scan non termine")

    file_bytes = instance.get("file_bytes")
    if not file_bytes:
        raise HTTPException(status_code=404, detail="Fichier non disponible en memoire")

    filename = instance.get("filename", "fichier_securise")
    return Response(
        content=file_bytes,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/history")
def get_history():
    return {"history": scan_history, "total": len(scan_history)}


@app.get("/stats")
def get_stats():
    return {
        "total":      len(scan_history),
        "clean":      sum(1 for s in scan_history if s["verdict"] == "CLEAN"),
        "suspicious": sum(1 for s in scan_history if s["verdict"] == "SUSPICIOUS"),
        "malicious":  sum(1 for s in scan_history if s["verdict"] == "MALICIOUS"),
    }


@app.delete("/history/{download_id}")
def delete_history_item(download_id: str):
    global scan_history
    scan_history = [s for s in scan_history if s["download_id"] != download_id]
    manager.destroy_instance(download_id)
    return {"status": "deleted"}


@app.delete("/history")
def clear_history():
    global scan_history
    scan_history = []
    return {"status": "cleared"}


@app.delete("/destroy/{download_id}")
def destroy_instance(download_id: str):
    manager.destroy_instance(download_id)
    return {"status": "destroyed"}


@app.get("/instances")
def list_instances():
    return {"instances": manager.list_instances()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=False, log_level="info")