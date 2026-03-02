import logging
import time
import requests

logger = logging.getLogger("cti.virustotal")

BASE = "https://www.virustotal.com/api/v3"


def lookup(sha256: str, api_key: str) -> dict:
    if not api_key:
        return {"error": "Clé API VT manquante", "malicious": 0, "suspicious": 0}

    try:
        r = requests.get(
            f"{BASE}/files/{sha256}",
            headers={"x-apikey": api_key},
            timeout=30,
        )
        if r.status_code == 404:
            return {"found": False, "malicious": 0, "suspicious": 0}
        r.raise_for_status()
        data = r.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        names = list(
            data.get("data", {})
            .get("attributes", {})
            .get("names", [])
        )[:5]
        return {
            "found":      True,
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless":   stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "names":      names,
            "permalink":  f"https://www.virustotal.com/gui/file/{sha256}",
        }
    except Exception as e:
        logger.warning(f"VT erreur: {e}")
        return {"error": str(e), "malicious": 0, "suspicious": 0}