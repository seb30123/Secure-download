import logging
import requests

logger = logging.getLogger("cti.hybrid_analysis")

BASE = "https://www.hybrid-analysis.com/api/v2"


def lookup(sha256: str, api_key: str) -> dict:
    if not api_key:
        return {"error": "Clé API HA manquante", "found": False}

    try:
        r = requests.get(
            f"{BASE}/search/hash",
            params={"hash": sha256},
            headers={
                "api-key":    api_key,
                "user-agent": "Falcon Sandbox",
                "accept":     "application/json",
            },
            timeout=30,
        )
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        results = r.json()
        if not results:
            return {"found": False}

        best = results[0]
        verdict = best.get("verdict", "")
        threat  = best.get("threat_score", 0)
        return {
            "found":        True,
            "verdict":      verdict,
            "threat_score": threat,
            "malicious":    verdict in ("malicious", "suspicious"),
            "av_detect":    best.get("av_detect", 0),
            "threat_level": best.get("threat_level", 0),
            "family":       best.get("vx_family", ""),
            "environment":  best.get("environment_description", ""),
            "permalink":    f"https://www.hybrid-analysis.com/sample/{sha256}",
        }
    except Exception as e:
        logger.warning(f"HybridAnalysis erreur: {e}")
        return {"error": str(e), "found": False}