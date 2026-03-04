#!/usr/bin/env python3
"""
Scanner d'archives ZIP, RAR, 7z, TAR, GZ.
Strategie rapide :
  1. ClamAV scan recursif sur tout le dossier extrait (1 seul appel)
  2. YARA uniquement sur fichiers a extensions dangereuses
  3. Analyse statique legere uniquement si suspects
"""
import logging
import os
import shutil
import subprocess
import zipfile

logger = logging.getLogger("archive_scanner")

EXTRACT_DIR    = "/sandbox/workdir/archive_contents"
MAX_FILES      = 200
MAX_FILE_SIZE  = 50  * 1024 * 1024   # 50 MB
MAX_TOTAL_SIZE = 500 * 1024 * 1024   # 500 MB
MAX_DEPTH      = 2
YARA_MAX_FILES = 2000  # Tous les fichiers — YARA est rapide (pattern matching pur)

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".scr", ".com", ".pif", ".hta", ".cpl",
    ".lnk", ".jar", ".apk", ".sh", ".elf",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".pdf", ".py", ".rb", ".pl",
}


def is_archive(path):
    try:
        import magic
        mime = magic.from_file(path, mime=True)
        return mime in {
            "application/zip", "application/x-zip-compressed",
            "application/x-rar-compressed", "application/vnd.rar",
            "application/x-7z-compressed", "application/x-tar",
            "application/gzip", "application/x-bzip2", "application/x-xz",
        }
    except Exception:
        ext = os.path.splitext(path)[1].lower()
        return ext in {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz"}


def _extract(archive_path, extract_to):
    ext = os.path.splitext(archive_path)[1].lower()

    if ext == ".zip" or zipfile.is_zipfile(archive_path):
        try:
            with zipfile.ZipFile(archive_path, "r") as z:
                total = sum(i.file_size for i in z.infolist())
                if total > MAX_TOTAL_SIZE:
                    return False, "too_large"
                z.extractall(extract_to)
            return True, "ok"
        except RuntimeError as e:
            if "password" in str(e).lower() or "encrypt" in str(e).lower():
                return False, "encrypted"
            return False, str(e)
        except Exception as e:
            return False, str(e)

    if ext == ".rar":
        r = subprocess.run(["unrar", "x", "-y", "-p-", archive_path, extract_to + "/"],
                           capture_output=True, timeout=60)
        out = r.stderr.decode(errors="replace").lower()
        if "encrypt" in out or "password" in out:
            return False, "encrypted"
        if r.returncode not in (0, 1):
            return False, r.stderr.decode(errors="replace")
        return True, "ok"

    r = subprocess.run(["7z", "x", "-y", f"-o{extract_to}", archive_path],
                       capture_output=True, timeout=60)
    out = (r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")).lower()
    if "wrong password" in out or "encrypted" in out:
        return False, "encrypted"
    if r.returncode != 0:
        return False, r.stderr.decode(errors="replace")
    return True, "ok"


def _collect_files(base_dir):
    files = []
    for root, _, filenames in os.walk(base_dir):
        for name in filenames:
            full = os.path.join(root, name)
            try:
                if os.path.getsize(full) <= MAX_FILE_SIZE:
                    files.append(full)
            except OSError:
                pass
    return files[:MAX_FILES]


def _clamav_scan_dir(directory):
    """Scan ClamAV recursif sur tout le dossier — 1 seul appel.
    On exclut les fichiers texte/code qui ne peuvent pas etre des malwares
    et qui prennent une eternite a scanner (ex: regles YARA de 100MB+).
    """
    # Extensions a ne PAS scanner (texte, code, config)
    exclude_ext = [
        ".yar", ".yara", ".rule",  # regles YARA — enormes fichiers texte
        ".py", ".rb", ".pl", ".sh", ".ts",
        ".js",  # JS est scanne par YARA si besoin
        ".md", ".txt", ".log", ".csv", ".sql",
        ".json", ".xml", ".html", ".htm", ".css",
        ".yml", ".yaml", ".ini", ".cfg", ".conf",
        ".rst", ".toml",
    ]
    cmd = ["clamscan", "--recursive", "--no-summary", "--infected"]
    for ext in exclude_ext:
        cmd.append(f"--exclude=\{ext}$")
    cmd.append(directory)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        infected = []
        for line in r.stdout.decode(errors="replace").splitlines():
            if line.endswith("FOUND"):
                parts = line.rsplit(":", 1)
                if len(parts) == 2:
                    relpath = os.path.relpath(parts[0].strip(), directory)
                    virus   = parts[1].replace("FOUND", "").strip()
                    infected.append({"name": relpath, "virus": virus})
        return {"infected": infected, "error": None}
    except subprocess.TimeoutExpired:
        return {"infected": [], "error": "ClamAV timeout"}
    except FileNotFoundError:
        return {"infected": [], "error": "clamscan non trouve"}
    except Exception as e:
        return {"infected": [], "error": str(e)}


def _yara_scan_files(files, base_dir):
    results = []
    try:
        import sys
        sys.path.insert(0, "/sandbox")
        from scanners.yara_scanner import YaraScanner
        yara = YaraScanner("/sandbox/rules")
        for fpath in files:
            try:
                yr = yara.scan(fpath)
                matches = yr.get("matches", [])
                if matches:
                    results.append({
                        "name":  os.path.relpath(fpath, base_dir),
                        "rules": [m["rule"] if isinstance(m, dict) else str(m) for m in matches],
                    })
            except Exception:
                pass
    except Exception as e:
        logger.warning(f"YARA non disponible: {e}")
    return results


def scan(archive_path, depth=0):
    if depth > MAX_DEPTH:
        return {"error": "Profondeur max atteinte", "files_infected": [], "files_suspicious": []}

    result = {
        "is_archive":          True,
        "archive_type":        os.path.splitext(archive_path)[1].lstrip(".").upper() or "ARCHIVE",
        "files_total":         0,
        "files_scanned":       0,
        "files_infected":      [],
        "files_suspicious":    [],
        "dangerous_extensions": [],
        "encrypted":           False,
        "nested_archives":     [],
        "max_score":           0,
        "verdict":             "CLEAN",
    }

    if os.path.exists(EXTRACT_DIR):
        shutil.rmtree(EXTRACT_DIR)
    os.makedirs(EXTRACT_DIR, exist_ok=True)

    ok, msg = _extract(archive_path, EXTRACT_DIR)
    if not ok:
        if msg == "encrypted":
            result["encrypted"] = True
            result["verdict"]   = "SUSPICIOUS"
            result["error"]     = "Archive chiffree non analysable"
        elif msg == "too_large":
            result["error"] = "Archive trop grande (>500 MB)"
        else:
            result["error"] = f"Extraction echouee: {msg}"
        return result

    all_files = _collect_files(EXTRACT_DIR)
    result["files_total"]   = len(all_files)
    result["files_scanned"] = len(all_files)

    # Extensions dangereuses
    for fpath in all_files:
        ext = os.path.splitext(fpath)[1].lower()
        if ext in DANGEROUS_EXTENSIONS:
            result["dangerous_extensions"].append(os.path.relpath(fpath, EXTRACT_DIR))

    # 1. ClamAV : 1 seul appel sur tout le dossier (RAPIDE)
    clam = _clamav_scan_dir(EXTRACT_DIR)
    if clam["error"]:
        logger.warning(f"ClamAV archive: {clam['error']}")
    result["files_infected"] = clam["infected"]

    # 2. YARA : tous les fichiers < 10 MB (YARA = pattern matching pur, rapide)
    YARA_SIZE_LIMIT = 10 * 1024 * 1024  # ignorer fichiers > 10 MB
    yara_targets = [
        f for f in all_files
        if os.path.getsize(f) <= YARA_SIZE_LIMIT
    ][:YARA_MAX_FILES]
    if yara_targets:
        result["files_suspicious"] = _yara_scan_files(yara_targets, EXTRACT_DIR)

    # 3. Archives imbriquees
    if depth < MAX_DEPTH:
        for fpath in all_files:
            if is_archive(fpath):
                nested = scan(fpath, depth + 1)
                result["nested_archives"].append({
                    "name":   os.path.relpath(fpath, EXTRACT_DIR),
                    "result": nested,
                })
                result["files_infected"].extend(nested.get("files_infected", []))

    # Score et verdict
    score = 0
    if result["files_infected"]:
        score = min(55 + len(result["files_infected"]) * 10, 90)
    elif result["files_suspicious"]:
        score = min(20 + len(result["files_suspicious"]) * 15, 70)
    elif result["dangerous_extensions"]:
        score = 15

    result["max_score"] = score
    result["verdict"] = (
        "MALICIOUS"  if score >= 60 else
        "SUSPICIOUS" if score >= 20 or result["dangerous_extensions"] else
        "CLEAN"
    )

    try:
        shutil.rmtree(EXTRACT_DIR)
    except Exception:
        pass

    return result