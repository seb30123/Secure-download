#!/usr/bin/env python3
"""
Agent sandbox — analyse LOCALE uniquement.
Appelé par l'orchestrateur après écriture du fichier dans le conteneur.
"""
import argparse
import hashlib
import json
import logging
import os
import subprocess
import sys

sys.path.insert(0, "/sandbox")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("agent")

WORKDIR   = "/sandbox/workdir"
RULES_DIR = "/sandbox/rules"
TARGET    = os.path.join(WORKDIR, "target")


def compute_hashes(path: str) -> dict:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def detect_mime(path: str) -> tuple[str, str]:
    """Retourne (mime_type, description) via python-magic."""
    try:
        import magic
        mime = magic.from_file(path, mime=True)
        desc = magic.from_file(path)
        return mime, desc
    except Exception as e:
        logger.warning(f"python-magic: {e}")
        # Fallback via commande file
        try:
            r = subprocess.run(["file", "-b", "--mime-type", path],
                               capture_output=True, timeout=5)
            mime = r.stdout.decode().strip()
            r2 = subprocess.run(["file", "-b", path], capture_output=True, timeout=5)
            desc = r2.stdout.decode().strip()
            return mime, desc
        except Exception:
            return "application/octet-stream", "unknown"


def run(url: str, filename: str, skip_download: bool):
    report = {
        "filename":      filename,
        "url":           url,
        "verdict":       "UNKNOWN",
        "score":         0,
        "scanners":      {},
        "hashes":        {},
        "size_bytes":    0,
        "file_type":     "",
        "file_type_desc": "",
    }

    if not skip_download:
        import requests as req
        try:
            logger.info(f"Téléchargement: {url}")
            r = req.get(url, stream=True, timeout=120)
            r.raise_for_status()
            with open(TARGET, "wb") as f:
                for chunk in r.iter_content(65536):
                    if chunk: f.write(chunk)
        except Exception as e:
            report["error"] = str(e)
            _save(report); sys.exit(1)
    else:
        logger.info("Mode --skip-download: fichier déjà présent")
        if not os.path.exists(TARGET):
            report["error"] = "Fichier target introuvable"
            _save(report); sys.exit(1)

    report["hashes"]     = compute_hashes(TARGET)
    report["size_bytes"] = os.path.getsize(TARGET)

    # ── Détection type MIME ───────────────────────────────────────────────────
    mime, desc = detect_mime(TARGET)
    report["file_type"]      = mime
    report["file_type_desc"] = desc
    logger.info(f"Type: {mime} | {desc[:60]}")

    # ── Analyse statique (entropie, strings, sections) ────────────────────────
    try:
        from scanners.static_analyzer import StaticAnalyzer
        report["scanners"]["static"] = StaticAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["static"] = {"error": str(e)}
        logger.warning(f"Static: {e}")

    # ── Métadonnées exiftool ──────────────────────────────────────────────────
    try:
        from scanners.metadata_analyzer import MetadataAnalyzer
        report["scanners"]["metadata"] = MetadataAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["metadata"] = {"error": str(e)}
        logger.warning(f"Metadata: {e}")

    # ── Analyse PE ────────────────────────────────────────────────────────────
    is_pe = "dosexec" in mime or "msdownload" in mime or \
            filename.lower().endswith((".exe", ".dll", ".sys", ".scr", ".drv"))
    if is_pe:
        try:
            from scanners.pe_analyzer import PEAnalyzer
            report["scanners"]["pe"] = PEAnalyzer(TARGET).analyze()
        except Exception as e:
            report["scanners"]["pe"] = {"error": str(e)}
            logger.warning(f"PE: {e}")

    # ── Analyse Office ────────────────────────────────────────────────────────
    is_office = any(filename.lower().endswith(ext) for ext in
                    (".doc",".docx",".xls",".xlsx",".ppt",".pptx",".xlsm",".docm",".xlam"))
    if is_office or "officedocument" in mime or "msword" in mime:
        try:
            from scanners.office_analyzer import OfficeAnalyzer
            report["scanners"]["office"] = OfficeAnalyzer(TARGET).analyze()
        except Exception as e:
            report["scanners"]["office"] = {"error": str(e)}
            logger.warning(f"Office: {e}")

    # ── Analyse PDF ───────────────────────────────────────────────────────────
    if "pdf" in mime or filename.lower().endswith(".pdf"):
        try:
            from scanners.pdf_analyzer import PDFAnalyzer
            report["scanners"]["pdf"] = PDFAnalyzer(TARGET).analyze()
        except Exception as e:
            report["scanners"]["pdf"] = {"error": str(e)}
            logger.warning(f"PDF: {e}")

    # ── YARA ──────────────────────────────────────────────────────────────────
    try:
        from scanners.yara_scanner import YaraScanner
        report["scanners"]["yara"] = YaraScanner(RULES_DIR).scan(TARGET)
    except Exception as e:
        report["scanners"]["yara"] = {"error": str(e), "matches": []}
        logger.warning(f"YARA: {e}")

    # ── ClamAV ────────────────────────────────────────────────────────────────
    try:
        from scanners.clamav_scanner import ClamAVScanner
        report["scanners"]["clamav"] = ClamAVScanner().scan(TARGET)
    except Exception as e:
        report["scanners"]["clamav"] = {"error": str(e), "infected": False}
        logger.warning(f"ClamAV: {e}")

    # ── Analyse comportementale strace (ELF uniquement) ───────────────────────
    try:
        with open(TARGET, "rb") as f:
            magic_bytes = f.read(4)
        if magic_bytes == b"\x7fELF":
            from scanners.behavioral import BehavioralAnalyzer
            report["scanners"]["behavioral"] = BehavioralAnalyzer(TARGET).analyze()
    except Exception as e:
        logger.warning(f"Behavioral: {e}")

    # Verdict préliminaire (sera recalculé côté orchestrateur avec les CTI)
    report["verdict"] = "PENDING_CTI"
    logger.info("Analyse locale terminée")
    _save(report)
    sys.exit(0)


def _save(report: dict):
    path = os.path.join(WORKDIR, "report.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    logger.info(f"Rapport: {path}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url",           default="")
    p.add_argument("--filename",      default="unknown")
    p.add_argument("--skip-download", action="store_true")
    a = p.parse_args()
    run(a.url, a.filename, a.skip_download)