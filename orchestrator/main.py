import base64
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, BackgroundTasks, File, Form, UploadFile, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from instance_manager import InstanceManager
from config import settings
import database as db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("orchestrator")

manager = InstanceManager()
chunk_buffers: dict = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    logger.info("Orchestrateur démarré.")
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
    download_id = payload.download_id or str(uuid.uuid4())
    logger.info(f"[{download_id}] Upload: {payload.filename} ({len(payload.data)} chars b64)")
    try:
        file_bytes = base64.b64decode(payload.data)
        manager.create_instance(download_id, file_bytes=file_bytes)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    def scan_and_save():
        manager.run_scan_from_bytes(download_id, file_bytes, payload.filename, payload.url)
        report = manager.get_report(download_id)
        if report and report.get("verdict"):
            db.save_scan(
                download_id, payload.filename, payload.url,
                report.get("verdict","UNKNOWN"), report.get("score",0),
                report.get("size_bytes",0), report.get("file_type",""), report
            )

    background_tasks.add_task(scan_and_save)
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
    chunk_data = await file.read()
    if download_id not in chunk_buffers:
        chunk_buffers[download_id] = {
            "chunks": [None] * total_chunks,
            "total": total_chunks,
            "filename": filename,
            "url": url,
            "received": 0,
        }
        manager.create_instance(download_id)
        logger.info(f"[{download_id}] Chunked démarré: {filename} ({total_chunks} chunks)")

    buf = chunk_buffers[download_id]
    buf["chunks"][chunk_index] = chunk_data
    buf["received"] += 1

    if is_last.lower() == "true" or buf["received"] == total_chunks:
        file_bytes = b"".join(c for c in buf["chunks"] if c is not None)
        fname, furl = buf["filename"], buf["url"]
        del chunk_buffers[download_id]
        logger.info(f"[{download_id}] Assemblage: {len(file_bytes)} bytes")
        with manager._lock:
            if download_id in manager.instances:
                manager.instances[download_id]["file_bytes"] = file_bytes

        def scan_and_save():
            manager.run_scan_from_bytes(download_id, file_bytes, fname, furl)
            report = manager.get_report(download_id)
            if report and report.get("verdict"):
                db.save_scan(
                    download_id, fname, furl,
                    report.get("verdict","UNKNOWN"), report.get("score",0),
                    report.get("size_bytes",0), report.get("file_type",""), report
                )

        background_tasks.add_task(scan_and_save)

    return {"download_id": download_id, "status": "chunk_received", "chunk": chunk_index}


@app.get("/status/{download_id}")
def get_status(download_id: str):
    return manager.get_status(download_id)


@app.get("/report/{download_id}")
def get_report(download_id: str):
    # Chercher d'abord en mémoire (scan en cours ou récent)
    status = manager.get_status(download_id)
    if status.get("status") != "unknown":
        current = status.get("status", "pending")
        labels = {
            "created":     "Création du sandbox…",
            "downloading": "Réception du fichier…",
            "scanning":    "Analyse locale (ClamAV · YARA · PE · PDF · macros)…",
            "cti_lookup":  "Requêtes CTI (VirusTotal · MalwareBazaar · HybridAnalysis)…",
            "done":        "Terminé",
            "error":       "Erreur",
        }
        if current == "error":
            return {"ready": False, "status": "error", "error": status.get("error", "Erreur inconnue")}
        if current != "done":
            return {"ready": False, "status": current, "label": labels.get(current, current)}
        raw = manager.get_report(download_id)
        if raw and "verdict" in raw:
            return {"ready": True, "report": raw}

    # Chercher dans la base de données (scan passé)
    stored = db.get_report(download_id)
    if stored:
        return {"ready": True, "report": stored}

    raise HTTPException(status_code=404, detail="Instance introuvable")


@app.get("/report/{download_id}/export")
def export_report_html(download_id: str):
    """Exporte le rapport complet en HTML standalone."""
    # Chercher en mémoire puis en DB
    report = None
    status = manager.get_status(download_id)
    if status.get("status") == "done":
        report = manager.get_report(download_id)
    if not report:
        report = db.get_report(download_id)
    if not report:
        raise HTTPException(status_code=404, detail="Rapport introuvable")

    html = generate_html_report(report, download_id)
    filename = report.get("filename", "rapport") + "_report.html"
    return Response(
        content=html,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/download/{download_id}")
def download_file_endpoint(download_id: str):
    instance = manager.get_instance(download_id)
    if not instance:
        raise HTTPException(status_code=404, detail="Instance introuvable")
    if instance.get("status") != "done":
        raise HTTPException(status_code=400, detail="Scan non terminé")
    file_bytes = instance.get("file_bytes")
    if not file_bytes:
        raise HTTPException(status_code=404, detail="Fichier non disponible en mémoire")
    filename = instance.get("filename", "fichier_securise")
    return Response(
        content=file_bytes,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/history")
def get_history():
    return {"history": db.get_history(), "total": db.get_stats()["total"]}


@app.get("/stats")
def get_stats():
    return db.get_stats()


@app.delete("/history/{download_id}")
def delete_history_item(download_id: str):
    db.delete_scan(download_id)
    manager.destroy_instance(download_id)
    return {"status": "deleted"}


@app.delete("/history")
def clear_history():
    db.clear_all()
    return {"status": "cleared"}


@app.delete("/destroy/{download_id}")
def destroy_instance(download_id: str):
    manager.destroy_instance(download_id)
    return {"status": "destroyed"}


@app.get("/instances")
def list_instances():
    return {"instances": manager.list_instances()}


# ── Générateur HTML ───────────────────────────────────────────────────────────

def generate_html_report(report: dict, download_id: str) -> str:
    verdict  = report.get("verdict", "UNKNOWN")
    score    = report.get("score", 0)
    filename = report.get("filename", "—")
    ft       = report.get("file_type", "—")
    size     = report.get("size_bytes", 0)
    hashes   = report.get("hashes", {})
    scanners = report.get("scanners", {})
    st       = scanners.get("static", {})

    colors = {"CLEAN": "#3fb950", "SUSPICIOUS": "#d29922", "MALICIOUS": "#f85149"}
    color  = colors.get(verdict, "#8b949e")

    def fmt_bytes(b):
        if b < 1024: return f"{b} B"
        if b < 1048576: return f"{b/1024:.1f} KB"
        return f"{b/1048576:.2f} MB"

    def sc_row(name, value, cls=""):
        return f'<tr><td class="sc-name">{name}</td><td class="sc-val {cls}">{value}</td></tr>'

    # Scanners
    rows = ""
    vt = scanners.get("virustotal", {})
    rows += sc_row("VirusTotal", f"{vt.get('malicious',0)} détection(s)" if not vt.get('error') else vt.get('error','—'),
                   "red" if vt.get('malicious',0) > 0 else "")
    mb = scanners.get("malwarebazaar", {})
    rows += sc_row("MalwareBazaar", "Connu" if mb.get("found") else "N/A", "red" if mb.get("found") else "")
    ha = scanners.get("hybrid_analysis", {})
    rows += sc_row("HybridAnalysis", f"Score {ha.get('threat_score','?')}" if not ha.get('error') else ha.get('error','—'),
                   "red" if ha.get("malicious") else "")
    clamav = scanners.get("clamav", {})
    rows += sc_row("ClamAV", clamav.get("virus_name","Infecté") if clamav.get("infected") else "Propre",
                   "red" if clamav.get("infected") else "green")
    yara = scanners.get("yara", {})
    matches = yara.get("matches", [])
    rows += sc_row("YARA", f"{len(matches)} règle(s)" if matches else "Aucune correspondance",
                   "red" if matches else "green")
    warns = len(st.get("suspicious_strings", [])) + len(st.get("suspicious_sections", []))
    rows += sc_row("Statique", f"{warns} indicateur(s)" if warns else "Normal", "yellow" if warns else "")
    pe = scanners.get("pe", {})
    rows += sc_row("PE/EXE", "Packé" if pe.get("packed") else ("Suspect" if pe.get("suspicious") else "Non PE"),
                   "yellow" if pe.get("packed") or pe.get("suspicious") else "")
    office = scanners.get("office", {})
    rows += sc_row("Office", "Macro auto-exec" if office.get("auto_exec") else ("Macros" if office.get("has_macros") else "Non Office"),
                   "red" if office.get("auto_exec") else "yellow" if office.get("has_macros") else "")
    pdf = scanners.get("pdf", {})
    rows += sc_row("PDF", "JavaScript" if pdf.get("javascript") else ("Auto-action" if pdf.get("auto_action") else "Non PDF"),
                   "red" if pdf.get("javascript") or pdf.get("auto_action") else "")

    iocs = st.get("suspicious_strings", [])
    ioc_html = " ".join(f'<span class="tag">{s}</span>' for s in iocs) if iocs else "Aucun indicateur"

    meta = scanners.get("metadata", {})
    meta_fields = ["FileType","MIMEType","Author","Creator","Software","CreateDate","ModifyDate"]
    meta_html = "<br>".join(f"<b>{k}:</b> {meta[k]}" for k in meta_fields if meta.get(k)) or "Aucune métadonnée"

    now = time.strftime("%Y-%m-%d %H:%M:%S")

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Rapport SecureDownload — {filename}</title>
<style>
  body {{ font-family: 'Segoe UI', sans-serif; background:#0d1117; color:#c9d1d9; max-width:800px; margin:0 auto; padding:20px; }}
  h1 {{ font-size:18px; color:#e6edf3; }}
  .header {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px; margin-bottom:16px; }}
  .verdict {{ font-size:28px; font-weight:700; color:{color}; }}
  .score   {{ font-size:13px; color:#8b949e; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; background:#161b22; border:1px solid #30363d; border-radius:6px; overflow:hidden; margin-bottom:16px; }}
  th {{ background:#21262d; padding:8px 12px; text-align:left; font-size:11px; color:#8b949e; text-transform:uppercase; }}
  td {{ padding:8px 12px; border-top:1px solid #21262d; font-size:13px; }}
  .sc-name {{ color:#8b949e; width:160px; }}
  .sc-val {{ font-weight:600; }}
  .red {{ color:#f85149; }} .green {{ color:#3fb950; }} .yellow {{ color:#d29922; }}
  .section {{ background:#161b22; border:1px solid #30363d; border-radius:6px; padding:12px; margin-bottom:16px; }}
  .section h3 {{ font-size:11px; color:#8b949e; text-transform:uppercase; margin-bottom:8px; }}
  .hash-row {{ font-family:monospace; font-size:11px; margin-bottom:4px; }}
  .hl {{ color:#8b949e; display:inline-block; width:50px; }}
  .tag {{ display:inline-block; background:#2d1f00; border:1px solid #bb8009; color:#d29922; font-size:11px; padding:2px 8px; border-radius:12px; margin:2px; }}
  .footer {{ font-size:11px; color:#8b949e; text-align:center; margin-top:20px; }}
</style>
</head>
<body>
<div class="header">
  <h1>🔍 Rapport SecureDownload</h1>
  <div>Fichier : <b>{filename}</b> · {fmt_bytes(size)} · {ft}</div>
  <div>Analysé le : {now}</div>
  <div class="verdict">{verdict}</div>
  <div class="score">Score de menace : {score}/100</div>
</div>

<table>
  <tr><th>Scanner</th><th>Résultat</th></tr>
  {rows}
</table>

<div class="section">
  <h3>Empreintes cryptographiques</h3>
  <div class="hash-row"><span class="hl">MD5</span>{hashes.get('md5','—')}</div>
  <div class="hash-row"><span class="hl">SHA1</span>{hashes.get('sha1','—')}</div>
  <div class="hash-row"><span class="hl">SHA256</span>{hashes.get('sha256','—')}</div>
</div>

<div class="section">
  <h3>Indicateurs détectés</h3>
  {ioc_html}
</div>

<div class="section">
  <h3>Métadonnées</h3>
  {meta_html}
</div>

<div class="section">
  <h3>Analyse statique</h3>
  Entropie: {st.get('entropy', 0):.4f} · Ratio imprimable: {(st.get('printable_ratio',0)*100):.1f}%
</div>

<div class="footer">
  Généré par SecureDownload v2.0 · {now} · ID: {download_id}
</div>
</body>
</html>"""


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=False, log_level="info")