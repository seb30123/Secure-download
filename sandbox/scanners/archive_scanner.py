#!/usr/bin/env python3
"""
Scanner d'archives ZIP, RAR, 7z, TAR, GZ.
Extrait chaque fichier et le scanne individuellement.
"""
import logging
import os
import shutil
import subprocess
import tempfile
import zipfile

logger = logging.getLogger("archive_scanner")

EXTRACT_DIR    = "/sandbox/workdir/archive_contents"
MAX_FILES      = 50       # max fichiers à scanner dans l'archive
MAX_FILE_SIZE  = 50 * 1024 * 1024  # 50 MB par fichier extrait
MAX_TOTAL_SIZE = 200 * 1024 * 1024 # 200 MB total extrait
MAX_DEPTH      = 2        # archives dans archives (zip bomb protection)

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".scr", ".com", ".pif", ".hta", ".cpl",
    ".lnk", ".jar", ".apk", ".deb", ".rpm", ".sh", ".elf",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".pdf", ".py", ".rb", ".pl",
}


def is_archive(path: str) -> bool:
    """Détecte si un fichier est une archive supportée."""
    try:
        import magic
        mime = magic.from_file(path, mime=True)
        archive_mimes = {
            "application/zip",
            "application/x-zip-compressed",
            "application/x-rar-compressed",
            "application/vnd.rar",
            "application/x-7z-compressed",
            "application/x-tar",
            "application/gzip",
            "application/x-bzip2",
            "application/x-xz",
        }
        return mime in archive_mimes
    except Exception:
        # Fallback sur l'extension
        ext = os.path.splitext(path)[1].lower()
        return ext in {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz"}


def _extract(archive_path: str, extract_to: str) -> tuple[bool, str]:
    """Extrait l'archive dans le dossier cible. Retourne (succès, message)."""
    ext = os.path.splitext(archive_path)[1].lower()

    # ZIP natif Python
    if ext == ".zip" or zipfile.is_zipfile(archive_path):
        try:
            with zipfile.ZipFile(archive_path, "r") as z:
                # Vérification zip bomb : taille totale non compressée
                total = sum(i.file_size for i in z.infolist())
                if total > MAX_TOTAL_SIZE:
                    return False, f"Archive trop grande non compressée ({total // 1048576} MB)"
                z.extractall(extract_to)
            return True, "ok"
        except Exception as e:
            return False, str(e)

    # RAR
    if ext == ".rar":
        r = subprocess.run(
            ["unrar", "x", "-y", "-p-", archive_path, extract_to + "/"],
            capture_output=True, timeout=30
        )
        if r.returncode not in (0, 1):
            return False, r.stderr.decode(errors="replace")
        return True, "ok"

    # 7z / TAR / GZ / BZ2 / XZ via p7zip
    r = subprocess.run(
        ["7z", "x", "-y", f"-o{extract_to}", archive_path],
        capture_output=True, timeout=30
    )
    if r.returncode != 0:
        return False, r.stderr.decode(errors="replace")
    return True, "ok"


def _collect_files(base_dir: str) -> list[str]:
    """Collecte tous les fichiers extraits (tri par taille décroissante)."""
    files = []
    for root, _, filenames in os.walk(base_dir):
        for name in filenames:
            full = os.path.join(root, name)
            try:
                size = os.path.getsize(full)
                if size <= MAX_FILE_SIZE:
                    files.append((full, size))
            except OSError:
                pass
    files.sort(key=lambda x: x[1], reverse=True)
    return [f for f, _ in files[:MAX_FILES]]


def scan(archive_path: str, depth: int = 0) -> dict:
    """
    Scanne une archive et retourne un rapport agrégé.
    """
    if depth > MAX_DEPTH:
        return {"error": "Profondeur max atteinte (zip bomb?)", "files": []}

    result = {
        "is_archive":    True,
        "archive_type":  os.path.splitext(archive_path)[1].lstrip(".").upper() or "ARCHIVE",
        "files_total":   0,
        "files_scanned": 0,
        "files_infected": [],
        "files_suspicious": [],
        "dangerous_extensions": [],
        "encrypted":     False,
        "nested_archives": [],
        "max_score":     0,
        "verdict":       "CLEAN",
        "files":         [],
    }

    # Créer dossier d'extraction propre
    if os.path.exists(EXTRACT_DIR):
        shutil.rmtree(EXTRACT_DIR)
    os.makedirs(EXTRACT_DIR, exist_ok=True)

    # Extraction
    ok, msg = _extract(archive_path, EXTRACT_DIR)
    if not ok:
        # Tentative de détection archive chiffrée
        if "encrypted" in msg.lower() or "password" in msg.lower() or "wrong password" in msg.lower():
            result["encrypted"] = True
            result["verdict"]   = "SUSPICIOUS"
            result["error"]     = "Archive chiffrée — contenu non analysable"
        else:
            result["error"] = f"Extraction échouée: {msg}"
        return result

    files = _collect_files(EXTRACT_DIR)
    result["files_total"]   = len(files)
    result["files_scanned"] = len(files)

    # Import des scanners disponibles dans le sandbox
    try:
        sys_path_backup = __import__("sys").path[:]
        __import__("sys").path.insert(0, "/sandbox")
        from scanners.clamav_scanner import ClamAVScanner
        from scanners.static_analyzer import StaticAnalyzer
        from scanners.yara_scanner    import YaraScanner
        clamav = ClamAVScanner()
        yara   = YaraScanner("/sandbox/rules")
        __import__("sys").path[:] = sys_path_backup
    except Exception as e:
        result["error"] = f"Import scanners: {e}"
        return result

    for fpath in files:
        fname = os.path.relpath(fpath, EXTRACT_DIR)
        ext   = os.path.splitext(fpath)[1].lower()
        size  = os.path.getsize(fpath)

        file_result = {
            "name":    fname,
            "size":    size,
            "verdict": "CLEAN",
            "score":   0,
        }

        # Extensions dangereuses
        if ext in DANGEROUS_EXTENSIONS:
            result["dangerous_extensions"].append(fname)
            file_result["score"] += 10

        # Archive imbriquée
        if is_archive(fpath) and depth < MAX_DEPTH:
            nested = scan(fpath, depth=depth + 1)
            result["nested_archives"].append({"name": fname, "result": nested})
            if nested.get("max_score", 0) > file_result["score"]:
                file_result["score"] = nested["max_score"]

        # ClamAV
        try:
            clam = clamav.scan(fpath)
            file_result["clamav"] = clam
            if clam.get("infected"):
                file_result["score"] += 55
                result["files_infected"].append({
                    "name": fname, "virus": clam.get("virus_name", "?")
                })
        except Exception as e:
            file_result["clamav"] = {"error": str(e)}

        # YARA
        try:
            yr = yara.scan(fpath)
            file_result["yara"] = yr
            matches = yr.get("matches", [])
            if matches:
                file_result["score"] += min(len(matches) * 20, 40)
                result["files_suspicious"].append({
                    "name": fname, "rules": matches
                })
        except Exception as e:
            file_result["yara"] = {"error": str(e)}

        # Analyse statique légère
        try:
            st = StaticAnalyzer(fpath).analyze()
            file_result["static"] = {
                "entropy":            st.get("entropy", 0),
                "suspicious_strings": st.get("suspicious_strings", []),
            }
            if st.get("entropy", 0) > 7.5:
                file_result["score"] += 10
            file_result["score"] += min(len(st.get("suspicious_strings", [])) * 2, 10)
        except Exception as e:
            file_result["static"] = {"error": str(e)}

        file_result["score"]   = min(file_result["score"], 100)
        file_result["verdict"] = (
            "MALICIOUS"  if file_result["score"] >= 60 else
            "SUSPICIOUS" if file_result["score"] >= 25 else
            "CLEAN"
        )

        if file_result["score"] > result["max_score"]:
            result["max_score"] = file_result["score"]

        result["files"].append(file_result)

    # Verdict global de l'archive
    result["verdict"] = (
        "MALICIOUS"  if result["max_score"] >= 60 else
        "SUSPICIOUS" if result["max_score"] >= 25 or
                        result["dangerous_extensions"] or
                        result["encrypted"] else
        "CLEAN"
    )

    # Nettoyer
    try:
        shutil.rmtree(EXTRACT_DIR)
    except Exception:
        pass

    return result