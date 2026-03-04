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
    # Recharger les clés API persistées
    vt = db.load_config("VT_API_KEY")
    ha = db.load_config("HA_API_KEY")
    mb = db.load_config("MB_API_KEY")
    gsb = db.load_config("GSB_API_KEY")
    wl = db.load_config("DOMAIN_WHITELIST")
    if vt:  settings.VT_API_KEY  = vt;  logger.info("VT_API_KEY rechargée depuis DB")
    if ha:  settings.HA_API_KEY  = ha;  logger.info("HA_API_KEY rechargée depuis DB")
    if mb:  settings.MB_API_KEY  = mb;  logger.info("MB_API_KEY rechargée depuis DB")
    if gsb: settings.GSB_API_KEY = gsb; logger.info("GSB_API_KEY rechargée depuis DB")
    if wl: settings.DOMAIN_WHITELIST = [d.strip() for d in wl.split(",") if d.strip()]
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
    mb_api_key:       str = ""
    gsb_api_key:      str = ""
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
        "mb_api_key_set":    bool(settings.MB_API_KEY),
        "gsb_api_key_set":   bool(settings.GSB_API_KEY),
        "domain_whitelist":  settings.DOMAIN_WHITELIST,
        "max_file_size_mb":  settings.MAX_FILE_SIZE // (1024 * 1024),
        "container_timeout": settings.CONTAINER_TIMEOUT,
    }


@app.post("/config")
def set_config(payload: ConfigPayload):
    if payload.vt_api_key:
        settings.VT_API_KEY = payload.vt_api_key
        db.save_config("VT_API_KEY", payload.vt_api_key)
        logger.info("VT_API_KEY sauvegardée")
    if payload.ha_api_key:
        settings.HA_API_KEY = payload.ha_api_key
        db.save_config("HA_API_KEY", payload.ha_api_key)
        logger.info("HA_API_KEY sauvegardée")
    if payload.mb_api_key:
        settings.MB_API_KEY = payload.mb_api_key
        db.save_config("MB_API_KEY", payload.mb_api_key)
        logger.info("MB_API_KEY sauvegardée")
    if payload.gsb_api_key:
        settings.GSB_API_KEY = payload.gsb_api_key
        db.save_config("GSB_API_KEY", payload.gsb_api_key)
        logger.info("GSB_API_KEY sauvegardée")
    if payload.domain_whitelist is not None:
        settings.DOMAIN_WHITELIST = [
            d.strip() for d in payload.domain_whitelist.split(",") if d.strip()
        ]
        db.save_config("DOMAIN_WHITELIST", payload.domain_whitelist)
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
    verdict   = report.get("verdict", "UNKNOWN")
    score     = report.get("score", 0)
    filename  = report.get("filename", "—")
    ft        = report.get("file_type", "—")
    ftd       = report.get("file_type_desc", "")
    size      = report.get("size_bytes", 0)
    hashes    = report.get("hashes", {})
    scanners  = report.get("scanners", {})
    st        = scanners.get("static", {})
    now       = time.strftime("%Y-%m-%d %H:%M:%S")

    def fmt_bytes(b):
        if b < 1024: return f"{b} B"
        if b < 1048576: return f"{b/1024:.1f} KB"
        return f"{b/1048576:.2f} MB"

    # ── Couleurs ──────────────────────────────────────────────────────────────
    colors   = {"CLEAN": "#3fb950", "SUSPICIOUS": "#d29922", "MALICIOUS": "#f85149"}
    bg_colors= {"CLEAN": "#0f2918",  "SUSPICIOUS": "#2d1f00",  "MALICIOUS": "#2a0f0f"}
    borders  = {"CLEAN": "#1a7f37",  "SUSPICIOUS": "#bb8009",  "MALICIOUS": "#cf222e"}
    icons    = {"CLEAN": "✅",        "SUSPICIOUS": "⚠️",        "MALICIOUS": "🚨"}
    color    = colors.get(verdict, "#8b949e")
    bg       = bg_colors.get(verdict, "#161b22")
    border   = borders.get(verdict, "#30363d")
    icon     = icons.get(verdict, "❓")

    # ── Résumé simple ─────────────────────────────────────────────────────────
    risk_label = {"CLEAN": "Faible", "SUSPICIOUS": "Modéré", "MALICIOUS": "Élevé"}.get(verdict, "Inconnu")
    risk_desc  = {
        "CLEAN":      "Ce fichier n'a déclenché aucune alerte significative. Il semble sûr à utiliser.",
        "SUSPICIOUS": "Ce fichier présente des caractéristiques inhabituelles. Soyez prudent et vérifiez sa provenance avant de l'exécuter.",
        "MALICIOUS":  "Ce fichier est identifié comme dangereux. Ne l'ouvrez pas et supprimez-le immédiatement.",
    }.get(verdict, "Impossible de déterminer le niveau de risque.")

    advice = {
        "CLEAN":      ["✔ Vous pouvez utiliser ce fichier normalement.", "✔ Continuez à télécharger depuis des sources de confiance."],
        "SUSPICIOUS": ["⚠ N'exécutez pas ce fichier sans vérification supplémentaire.", "⚠ Vérifiez la source du téléchargement.", "⚠ Si vous n'attendiez pas ce fichier, supprimez-le."],
        "MALICIOUS":  ["✘ Ne pas ouvrir ni exécuter ce fichier.", "✘ Supprimez-le immédiatement.", "✘ Si vous l'avez déjà ouvert, lancez une analyse antivirus complète.", "✘ Changez vos mots de passe par précaution."],
    }.get(verdict, [])

    # Alertes principales
    alerts = []
    vt   = scanners.get("virustotal", {})
    if vt.get("malicious", 0) > 0:
        alerts.append(f"🔴 VirusTotal : {vt['malicious']} moteur(s) antivirus ont détecté ce fichier comme malveillant")
    if scanners.get("malwarebazaar", {}).get("found"):
        sig = scanners["malwarebazaar"].get("signature", "")
        alerts.append(f"🔴 MalwareBazaar : fichier connu{' — ' + sig if sig else ''}")
    if scanners.get("clamav", {}).get("infected"):
        alerts.append(f"🔴 ClamAV : {scanners['clamav'].get('virus_name', 'Virus détecté')}")
    yara_m = scanners.get("yara", {}).get("matches", [])
    if yara_m:
        names = [m["rule"] if isinstance(m, dict) else str(m) for m in yara_m[:3]]
        alerts.append(f"🟠 YARA : {len(yara_m)} règle(s) déclenchée(s) — {', '.join(names)}")
    if scanners.get("office", {}).get("auto_exec"):
        alerts.append("🔴 Office : macro à exécution automatique détectée")
    if scanners.get("pdf", {}).get("javascript"):
        alerts.append("🔴 PDF : JavaScript embarqué détecté")
    arch = scanners.get("archive", {})
    if arch and not arch.get("error") and arch.get("files_infected"):
        alerts.append(f"🔴 Archive : {len(arch['files_infected'])} fichier(s) infecté(s) à l'intérieur")

    alerts_html = "".join(f'<div class="alert-row">{a}</div>' for a in alerts) if alerts else                   '<div class="alert-row ok">✔ Aucune alerte majeure détectée</div>'

    advice_html = "".join(f'<div class="advice-row">{a}</div>' for a in advice)

    # Score bar
    score_pct = score
    score_color = "#3fb950" if score < 25 else "#d29922" if score < 60 else "#f85149"

    # ── Section technique ─────────────────────────────────────────────────────

    def sc_row(name, value, cls="", detail=""):
        detail_td = f'<td class="sc-detail-col">{detail}</td>' if detail else '<td class="sc-detail-col">—</td>'
        return f'<tr><td class="sc-name">{name}</td><td class="sc-val {cls}">{value}</td>{detail_td}</tr>'

    rows = ""
    # VirusTotal
    vt_detail = ""
    if not vt.get("error"):
        vt_detail = f"Malveillants: {vt.get('malicious',0)} · Suspects: {vt.get('suspicious',0)} · Propres: {vt.get('harmless',0)}"
        if vt.get("names"): vt_detail += f"<br>Noms: {', '.join(vt['names'][:3])}"
        if vt.get("permalink"): vt_detail += f'<br><a href="{vt["permalink"]}" style="color:#58a6ff">Voir sur VirusTotal</a>'
    rows += sc_row("VirusTotal",
        f"{vt.get('malicious',0)} détection(s)" if not vt.get('error') else vt.get('error','—'),
        "red" if vt.get('malicious',0) > 0 else ("green" if not vt.get("error") else ""),
        vt_detail or vt.get("error","—"))

    # MalwareBazaar
    mb = scanners.get("malwarebazaar", {})
    mb_detail = ""
    if mb.get("found"):
        mb_detail = f"Signature: {mb.get('signature','?')}<br>Premier vu: {mb.get('first_seen','?')}"
        if mb.get("tags"): mb_detail += f"<br>Tags: {', '.join(mb['tags'])}"
        if mb.get("permalink"): mb_detail += f'<br><a href="{mb["permalink"]}" style="color:#58a6ff">Voir sur MalwareBazaar</a>'
    rows += sc_row("MalwareBazaar",
        "Connu — MALVEILLANT" if mb.get("found") else ("Non trouvé" if not mb.get("error") else mb.get("error","—")),
        "red" if mb.get("found") else "",
        mb_detail or ("Hash inconnu de MalwareBazaar" if not mb.get("error") else mb.get("error","—")))

    # HybridAnalysis
    ha = scanners.get("hybrid_analysis", {})
    ha_detail = ""
    if not ha.get("error"):
        ha_detail = f"Score: {ha.get('threat_score','?')}/100 · Verdict: {ha.get('verdict','?')}"
        if ha.get("malware_family"): ha_detail += f"<br>Famille: {ha['malware_family']}"
    rows += sc_row("HybridAnalysis",
        f"Score {ha.get('threat_score','?')}" if not ha.get('error') else ha.get('error','—'),
        "red" if ha.get("malicious") else "",
        ha_detail or ha.get("error","—"))

    # ClamAV
    clamav = scanners.get("clamav", {})
    rows += sc_row("ClamAV",
        clamav.get("virus_name","Infecté") if clamav.get("infected") else "Propre",
        "red" if clamav.get("infected") else "green",
        f"Virus: {clamav.get('virus_name','?')}" if clamav.get("infected") else "Aucun virus détecté par ClamAV")

    # YARA
    yara_detail = ""
    if yara_m:
        yara_detail = "<br>".join(
            f"• {m['rule'] if isinstance(m,dict) else m}" +
            (f" [{', '.join(m['tags'])}]" if isinstance(m,dict) and m.get('tags') else "") +
            (f"<br>&nbsp;&nbsp;<i style='color:#8b949e;font-size:11px'>{m['meta'].get('description','')}</i>" if isinstance(m,dict) and m.get('meta',{}).get('description') else "")
            for m in yara_m
        )
    rows += sc_row("YARA",
        f"{len(yara_m)} règle(s)" if yara_m else "Aucune correspondance",
        "red" if yara_m else "green",
        yara_detail or "Aucune règle YARA déclenchée")

    # Statique
    warns = len(st.get("suspicious_strings", [])) + len(st.get("suspicious_sections", []))
    st_detail = f"Entropie: {st.get('entropy',0):.4f} · Ratio imprimable: {(st.get('printable_ratio',0)*100):.1f}%"
    if st.get("suspicious_strings"):
        st_detail += "<br>Chaînes suspectes: " + ", ".join(f"<code>{s}</code>" for s in st["suspicious_strings"][:5])
    if st.get("suspicious_sections"):
        st_detail += "<br>Sections suspectes: " + ", ".join(st["suspicious_sections"])
    rows += sc_row("Analyse statique",
        f"{warns} indicateur(s)" if warns else "Normal",
        "yellow" if warns else "green",
        st_detail)

    # PE
    pe = scanners.get("pe", {})
    pe_detail = ""
    if not pe.get("error"):
        pe_detail = f"Type: {'DLL' if pe.get('is_dll') else 'EXE'}"
        if pe.get("compile_time"): pe_detail += f" · Compilé: {pe['compile_time']}"
        if pe.get("packed"):       pe_detail += "<br>⚠ Fichier packé (UPX/Themida/...)"
        if pe.get("suspicious_imports"):
            pe_detail += "<br>Imports suspects: " + ", ".join(f"<code>{i}</code>" for i in pe["suspicious_imports"][:5])
    rows += sc_row("PE / EXE",
        "Packé" if pe.get("packed") else ("Suspect" if pe.get("suspicious") else ("Non PE" if pe.get("error") else "EXE/DLL")),
        "yellow" if pe.get("packed") or pe.get("suspicious") else "",
        pe_detail or "Fichier non PE/EXE")

    # Office
    office = scanners.get("office", {})
    off_detail = ""
    if office.get("auto_exec"):  off_detail = "⚠ Macro à exécution automatique"
    elif office.get("has_macros"): off_detail = f"Macros présentes : {', '.join(office.get('macros',[])[:3])}"
    rows += sc_row("Office",
        "Macro auto-exec" if office.get("auto_exec") else ("Macros" if office.get("has_macros") else "Non Office"),
        "red" if office.get("auto_exec") else ("yellow" if office.get("has_macros") else ""),
        off_detail or "Fichier non Office ou sans macro")

    # PDF
    pdf = scanners.get("pdf", {})
    pdf_detail = ""
    if pdf.get("javascript"):   pdf_detail += "JavaScript embarqué · "
    if pdf.get("auto_action"):  pdf_detail += "Action automatique · "
    if pdf.get("pages"):        pdf_detail += f"Pages: {pdf['pages']} · "
    if pdf.get("embedded_files"): pdf_detail += f"Fichiers embarqués: {pdf['embedded_files']}"
    rows += sc_row("PDF",
        "JavaScript" if pdf.get("javascript") else ("Auto-action" if pdf.get("auto_action") else "Non PDF"),
        "red" if pdf.get("javascript") or pdf.get("auto_action") else "",
        pdf_detail.rstrip(" · ") or "Fichier non PDF ou sans élément dangereux")

    # Archive
    arch_detail = ""
    if arch and not arch.get("error"):
        arch_detail = f"Fichiers analysés: {arch.get('files_scanned',0)}/{arch.get('files_total',0)} · Type: {arch.get('archive_type','?')}"
        if arch.get("encrypted"): arch_detail += "<br>⚠ Archive chiffrée — contenu non analysable"
        if arch.get("files_infected"):
            arch_detail += "<br>Infectés: " + ", ".join(f['name'] for f in arch['files_infected'][:3])
        if arch.get("dangerous_extensions"):
            arch_detail += "<br>Extensions dangereuses: " + ", ".join(arch["dangerous_extensions"][:5])
    if arch and not arch.get("error"):
        rows += sc_row("Archive",
            f"{len(arch.get('files_infected',[]))} infecté(s)" if arch.get("files_infected") else f"{arch.get('files_scanned',0)} fichier(s) propres",
            "red" if arch.get("files_infected") else "green",
            arch_detail)

    # Métadonnées
    meta = scanners.get("metadata", {})
    meta_fields = ["FileType","MIMEType","Author","Creator","Software","CreateDate","ModifyDate","OriginalFilename","GPSPosition"]
    meta_rows = "".join(
        f'<tr><td class="meta-key">{k}</td><td class="meta-val">{meta[k]}</td></tr>'
        for k in meta_fields if meta.get(k)
    ) or '<tr><td colspan="2" style="color:#8b949e">Aucune métadonnée notable</td></tr>'

    # Hashes
    hash_rows = ""
    for label, val in [("MD5", hashes.get("md5")), ("SHA1", hashes.get("sha1")), ("SHA256", hashes.get("sha256"))]:
        if val:
            hash_rows += f'<tr><td class="hash-label">{label}</td><td class="hash-val"><code>{val}</code></td></tr>'

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport SecureDownload — {filename}</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:'Segoe UI',system-ui,sans-serif; background:#0d1117; color:#c9d1d9; }}
  .page {{ max-width:900px; margin:0 auto; padding:24px 16px; }}

  /* Header */
  .header {{ background:{bg}; border:1px solid {border}; border-radius:10px; padding:20px 24px; margin-bottom:20px; display:flex; align-items:center; gap:20px; }}
  .header-icon {{ font-size:48px; line-height:1; }}
  .header-verdict {{ font-size:32px; font-weight:800; color:{color}; letter-spacing:1px; }}
  .header-score {{ font-size:13px; color:#8b949e; margin-top:4px; }}
  .header-meta {{ font-size:13px; color:#c9d1d9; margin-top:6px; line-height:1.7; }}
  .score-bar-wrap {{ margin-top:10px; background:#21262d; border-radius:4px; height:8px; width:200px; }}
  .score-bar {{ height:8px; border-radius:4px; background:{score_color}; width:{score_pct}%; transition:width 1s; }}

  /* Tabs */
  .tabs {{ display:flex; gap:0; margin-bottom:0; }}
  .tab {{ padding:10px 24px; cursor:pointer; background:#161b22; border:1px solid #30363d; border-bottom:none; border-radius:6px 6px 0 0; font-size:14px; font-weight:600; color:#8b949e; user-select:none; }}
  .tab.active {{ background:#1c2128; color:#e6edf3; border-bottom:1px solid #1c2128; }}
  .tab-content {{ display:none; background:#1c2128; border:1px solid #30363d; border-radius:0 6px 6px 6px; padding:24px; }}
  .tab-content.active {{ display:block; }}

  /* Simple tab */
  .risk-box {{ border-radius:8px; padding:16px 20px; margin-bottom:20px; background:{bg}; border:1px solid {border}; }}
  .risk-level {{ font-size:16px; font-weight:700; color:{color}; margin-bottom:6px; }}
  .risk-desc {{ font-size:14px; color:#c9d1d9; line-height:1.6; }}
  .alerts {{ margin-bottom:20px; }}
  .alerts h3 {{ font-size:12px; text-transform:uppercase; letter-spacing:.5px; color:#8b949e; margin-bottom:10px; }}
  .alert-row {{ padding:8px 12px; background:#161b22; border-left:3px solid #f85149; border-radius:0 4px 4px 0; margin-bottom:6px; font-size:13px; }}
  .alert-row.ok {{ border-left-color:#3fb950; color:#3fb950; }}
  .advice {{ margin-bottom:20px; }}
  .advice h3 {{ font-size:12px; text-transform:uppercase; letter-spacing:.5px; color:#8b949e; margin-bottom:10px; }}
  .advice-row {{ padding:8px 12px; font-size:13px; margin-bottom:4px; color:#c9d1d9; }}

  /* Technical tab */
  .section {{ margin-bottom:20px; }}
  .section h3 {{ font-size:11px; text-transform:uppercase; letter-spacing:.5px; color:#8b949e; margin-bottom:10px; padding-bottom:6px; border-bottom:1px solid #30363d; }}
  table.sc-table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  table.sc-table th {{ background:#21262d; padding:8px 10px; text-align:left; font-size:11px; color:#8b949e; text-transform:uppercase; border-bottom:1px solid #30363d; }}
  table.sc-table td {{ padding:8px 10px; border-bottom:1px solid #21262d; vertical-align:top; }}
  .sc-name {{ color:#8b949e; width:130px; font-size:12px; }}
  .sc-val {{ font-weight:600; width:160px; }}
  .sc-detail-col {{ font-size:12px; color:#8b949e; line-height:1.6; }}
  .red {{ color:#f85149; }} .green {{ color:#3fb950; }} .yellow {{ color:#d29922; }}
  code {{ background:#21262d; padding:1px 5px; border-radius:3px; font-size:11px; font-family:monospace; }}

  table.hash-table {{ width:100%; border-collapse:collapse; font-size:12px; font-family:monospace; }}
  table.hash-table td {{ padding:6px 8px; border-bottom:1px solid #21262d; }}
  .hash-label {{ color:#8b949e; width:60px; }}
  .hash-val {{ word-break:break-all; }}

  table.meta-table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  table.meta-table td {{ padding:6px 8px; border-bottom:1px solid #21262d; }}
  .meta-key {{ color:#8b949e; width:160px; }}

  .footer {{ font-size:11px; color:#8b949e; text-align:center; margin-top:24px; padding-top:16px; border-top:1px solid #21262d; }}
  a {{ color:#58a6ff; }}
  @media print {{
    .tabs {{ display:none; }}
    .tab-content {{ display:block !important; border:none; padding:0; }}
    .tab-content + .tab-content {{ margin-top:40px; }}
  }}
</style>
</head>
<body>
<div class="page">

  <!-- Header -->
  <div class="header">
    <div class="header-icon">{icon}</div>
    <div>
      <div class="header-verdict">{verdict}</div>
      <div class="header-score">Score de menace : {score}/100</div>
      <div class="score-bar-wrap"><div class="score-bar"></div></div>
      <div class="header-meta">
        <b>{filename}</b> · {fmt_bytes(size)} · {ft}<br>
        Analysé le {now}
      </div>
    </div>
  </div>

  <!-- Tabs -->
  <div class="tabs">
    <div class="tab active" onclick="switchTab('simple')">📋 Résumé</div>
    <div class="tab" onclick="switchTab('tech')">🔬 Technique</div>
  </div>

  <!-- Onglet Résumé -->
  <div class="tab-content active" id="tab-simple">
    <div class="risk-box">
      <div class="risk-level">Niveau de risque : {risk_label}</div>
      <div class="risk-desc">{risk_desc}</div>
    </div>

    <div class="alerts">
      <h3>Alertes détectées</h3>
      {alerts_html}
    </div>

    <div class="advice">
      <h3>Que faire ?</h3>
      {advice_html}
    </div>
  </div>

  <!-- Onglet Technique -->
  <div class="tab-content" id="tab-tech">

    <div class="section">
      <h3>Résultats des scanners</h3>
      <table class="sc-table">
        <tr><th>Scanner</th><th>Résultat</th><th>Détails</th></tr>
        {rows}
      </table>
    </div>

    <div class="section">
      <h3>Empreintes cryptographiques</h3>
      <table class="hash-table">
        {hash_rows}
      </table>
    </div>

    <div class="section">
      <h3>Métadonnées du fichier</h3>
      <table class="meta-table">
        {meta_rows}
      </table>
    </div>

    <div class="section">
      <h3>Analyse statique</h3>
      <table class="meta-table">
        <tr><td class="meta-key">Entropie</td><td>{st.get('entropy',0):.6f} <span style="color:#8b949e;font-size:11px">(>7.5 = potentiellement packé/chiffré)</span></td></tr>
        <tr><td class="meta-key">Ratio imprimable</td><td>{(st.get('printable_ratio',0)*100):.1f}%</td></tr>
        <tr><td class="meta-key">Type MIME</td><td>{ft}</td></tr>
        <tr><td class="meta-key">Description</td><td>{ftd}</td></tr>
        <tr><td class="meta-key">Taille</td><td>{fmt_bytes(size)}</td></tr>
      </table>
    </div>

  </div><!-- /tab-tech -->

  <div class="footer">
    Généré par SecureDownload v2.0 · {now} · ID: {download_id}
  </div>
</div>

<script>
function switchTab(name) {{
  document.querySelectorAll('.tab').forEach(function(t,i) {{
    t.classList.toggle('active', (i===0 && name==='simple') || (i===1 && name==='tech'));
  }});
  document.getElementById('tab-simple').classList.toggle('active', name==='simple');
  document.getElementById('tab-tech').classList.toggle('active', name==='tech');
}}
</script>
</body>
</html>"""



if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=False, log_level="info")