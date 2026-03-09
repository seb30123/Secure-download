#!/usr/bin/env python3
import argparse
import hashlib
import json
import logging
import os
import sys

import requests

sys.path.insert(0, "/sandbox")
from scanners.clamav_scanner  import ClamAVScanner
from scanners.static_analyzer import StaticAnalyzer
from scanners.yara_scanner    import YaraScanner

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("agent")

WORKDIR   = "/sandbox/workdir"
RULES_DIR = "/sandbox/rules"
TARGET    = os.path.join(WORKDIR, "target")

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".tar.gz",
    ".tar.bz2", ".tar.xz", ".tbz2", ".txz",
}


def download_file(url, cookies="", referer="", user_agent=""):
    logger.info(f"Téléchargement: {url}")
    headers = {
        "User-Agent": user_agent or "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "Accept": "*/*",
        "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
    }
    if referer:
        headers["Referer"] = referer
    if cookies:
        headers["Cookie"] = cookies

    r = requests.get(url, stream=True, timeout=120, headers=headers, allow_redirects=True)
    r.raise_for_status()
    with open(TARGET, "wb") as f:
        for chunk in r.iter_content(65536):
            if chunk:
                f.write(chunk)
    logger.info(f"Téléchargé: {os.path.getsize(TARGET)} bytes")


def compute_hashes(path):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5":    md5.hexdigest(),
        "sha1":   sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def detect_file_type(path):
    """Détecte le type MIME et vérifie si c'est une archive."""
    try:
        import magic
        mime = magic.from_file(path, mime=True)
        desc = magic.from_file(path)
        return mime, desc
    except Exception:
        return "application/octet-stream", "unknown"


def is_archive_file(path, filename=""):
    """Vérifie si le fichier est une archive (MIME + extension)."""
    try:
        import magic
        mime = magic.from_file(path, mime=True)
        archive_mimes = {
            "application/zip", "application/x-zip-compressed",
            "application/x-rar-compressed", "application/vnd.rar",
            "application/x-7z-compressed", "application/x-tar",
            "application/gzip", "application/x-bzip2", "application/x-xz",
        }
        if mime in archive_mimes:
            return True
    except Exception:
        pass
    # Fallback extension
    name = filename or path
    ext  = os.path.splitext(name)[1].lower()
    return ext in ARCHIVE_EXTENSIONS


def compute_verdict(report):
    score = 0
    s = report["scanners"]

    # Archive : utiliser le score max des fichiers internes
    arch = s.get("archive")
    if arch and not arch.get("error"):
        score = arch.get("max_score", 0)
        verdict = arch.get("verdict", "CLEAN")
        return verdict, score

    clamav = s.get("clamav", {})
    if clamav.get("infected"):
        score += 55

    yara = s.get("yara", {})
    matches = len(yara.get("matches", []))
    if matches >= 3:   score += 35
    elif matches >= 1: score += 20

    st = s.get("static", {})
    if st.get("entropy", 0) > 7.5:
        score += 10
    score += min(len(st.get("suspicious_strings", [])) * 2, 15)
    if st.get("suspicious_sections"):
        score += 10

    pe = s.get("pe", {})
    if pe.get("packed"):      score += 20
    if pe.get("suspicious"):  score += 15
    if pe.get("self_delete"): score += 25

    office = s.get("office", {})
    if office.get("auto_exec"):    score += 25
    elif office.get("has_macros"): score += 10

    pdf = s.get("pdf", {})
    if pdf.get("javascript"):   score += 20
    if pdf.get("auto_action"):  score += 25

    beh = s.get("behavioral", {})
    score += min(len(beh.get("network_attempts", [])) * 5, 15)
    score += min(len(beh.get("suspicious_syscalls", [])) * 5, 15)

    phi = s.get("phishing", {})
    score += min(phi.get("phishing_score", 0) // 2, 40)  # max +40 depuis phishing

    score   = min(score, 100)
    verdict = "MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 25 else "CLEAN"
    return verdict, score


def _save(report):
    with open(os.path.join(WORKDIR, "report.json"), "w") as f:
        json.dump(report, f, indent=2)


def run(url, filename, skip_download, cookies, referer, user_agent):
    report = {
        "filename":   filename,
        "url":        url,
        "verdict":    "UNKNOWN",
        "score":      0,
        "scanners":   {},
        "hashes":     {},
        "size_bytes": 0,
        "file_type":  "",
    }

    if skip_download:
        logger.info("Fichier déjà présent (upload depuis extension)")
        if not os.path.exists(TARGET):
            report["error"] = "Fichier target introuvable dans workdir"
            _save(report)
            sys.exit(1)
    else:
        try:
            download_file(url, cookies, referer, user_agent)
        except Exception as e:
            report["error"] = str(e)
            _save(report)
            sys.exit(1)

    report["hashes"]     = compute_hashes(TARGET)
    report["size_bytes"] = os.path.getsize(TARGET)

    # Détection type
    mime, desc = detect_file_type(TARGET)
    report["file_type"] = mime
    report["file_type_desc"] = desc
    logger.info(f"Type: {mime} ({desc[:80]})")

    # ── ARCHIVE : analyse de chaque fichier interne ───────────────────────────
    if is_archive_file(TARGET, filename):
        logger.info("Archive détectée — analyse des fichiers internes")
        try:
            from scanners.archive_scanner import scan as archive_scan
            arch_result = archive_scan(TARGET)
            report["scanners"]["archive"] = arch_result
            logger.info(
                f"Archive: {arch_result.get('files_scanned',0)} fichiers scannés, "
                f"verdict={arch_result.get('verdict','?')}, "
                f"infectés={len(arch_result.get('files_infected',[]))}"
            )
        except Exception as e:
            logger.error(f"Erreur archive_scanner: {e}")
            report["scanners"]["archive"] = {"error": str(e)}

        # Scanner quand même l'archive entière avec ClamAV
        try:
            report["scanners"]["clamav"] = ClamAVScanner().scan(TARGET)
        except Exception as e:
            report["scanners"]["clamav"] = {"error": str(e), "infected": False}


        # Remonter les matches YARA de l'archive dans scanners.yara
        arch = report["scanners"].get("archive", {})
        yara_matches = []
        for sf in arch.get("files_suspicious", []):
            for rule in sf.get("rules", []):
                yara_matches.append({"rule": rule, "tags": [], "meta": {}})
        if not arch.get("error"):
            report["scanners"]["yara"] = {
                "infected": len(yara_matches) > 0,
                "matches":  yara_matches,
            }
        report["verdict"], report["score"] = compute_verdict(report)
        logger.info(f"Verdict: {report['verdict']} (score={report['score']})")
        _save(report)
        sys.exit(0)

    # ── FICHIER NORMAL ────────────────────────────────────────────────────────
    try:
        report["scanners"]["static"] = StaticAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["static"] = {"error": str(e)}

    try:
        report["scanners"]["yara"] = YaraScanner(RULES_DIR).scan(TARGET)
    except Exception as e:
        report["scanners"]["yara"] = {"error": str(e), "matches": []}

    try:
        report["scanners"]["clamav"] = ClamAVScanner().scan(TARGET)
    except Exception as e:
        report["scanners"]["clamav"] = {"error": str(e), "infected": False}

    # PE analyzer
    try:
        sys.path.insert(0, "/sandbox")
        from scanners.pe_analyzer import PEAnalyzer
        report["scanners"]["pe"] = PEAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["pe"] = {"error": str(e)}

    # Office analyzer
    try:
        from scanners.office_analyzer import OfficeAnalyzer
        report["scanners"]["office"] = OfficeAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["office"] = {"error": str(e)}

    # PDF analyzer
    try:
        from scanners.pdf_analyzer import PDFAnalyzer
        report["scanners"]["pdf"] = PDFAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["pdf"] = {"error": str(e)}

    # Metadata
    try:
        from scanners.metadata_analyzer import MetadataExtractor
        report["scanners"]["metadata"] = MetadataExtractor(TARGET).extract()
    except Exception as e:
        report["scanners"]["metadata"] = {"error": str(e)}


    # Phishing scanner
    try:
        from orchestrator.scanners.phishing_scanner import PhishingScanner
        gsb_key = os.environ.get("GSB_API_KEY", "").strip()
        report["scanners"]["phishing"] = PhishingScanner(TARGET, gsb_key).analyze()
    except Exception as e:
        report["scanners"]["phishing"] = {"error": str(e)}
    # Behavioral (strace)
    try:
        from scanners.behavioral import BehavioralAnalyzer
        report["scanners"]["behavioral"] = BehavioralAnalyzer(TARGET).analyze()
    except Exception as e:
        report["scanners"]["behavioral"] = {"error": str(e)}

    report["verdict"], report["score"] = compute_verdict(report)
    logger.info(f"Verdict: {report['verdict']} (score={report['score']})")
    _save(report)
    sys.exit(0)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url",           required=True)
    p.add_argument("--filename",      default="unknown")
    p.add_argument("--skip-download", action="store_true")
    p.add_argument("--cookies",       default="")
    p.add_argument("--referer",       default="")
    p.add_argument("--user-agent",    default="")
    a = p.parse_args()
    run(a.url, a.filename, a.skip_download, a.cookies, a.referer, a.user_agent)