SEVERITY_COLORS = {"MALICIOUS": "#FF4444", "SUSPICIOUS": "#FF8C00", "CLEAN": "#00C851", "UNKNOWN": "#9E9E9E"}
SEVERITY_ICONS  = {"MALICIOUS": "🔴", "SUSPICIOUS": "🟠", "CLEAN": "🟢", "UNKNOWN": "⚪"}


def build_summary(report: dict) -> dict:
    verdict  = report.get("verdict", "UNKNOWN")
    score    = report.get("score", 0)
    scanners = report.get("scanners", {})
    detections = []

    # VirusTotal
    vt = scanners.get("virustotal", {})
    if vt.get("malicious", 0) > 0:
        detections.append({"scanner": "VirusTotal", "severity": "high",
                           "detail": f"{vt['malicious']}/{vt.get('total','?')} moteurs ont détecté une menace"})
    elif vt.get("error"):
        detections.append({"scanner": "VirusTotal", "severity": "info", "detail": vt["error"]})
    else:
        detections.append({"scanner": "VirusTotal", "severity": "low", "detail": "Aucune détection"})

    # YARA
    yara = scanners.get("yara", {})
    if yara.get("matches"):
        for m in yara["matches"]:
            detections.append({"scanner": "YARA", "severity": "high",
                               "detail": f"Règle: {m['rule']} — {m.get('description', '')}"})
    elif yara.get("error"):
        detections.append({"scanner": "YARA", "severity": "info", "detail": yara["error"]})
    else:
        detections.append({"scanner": "YARA", "severity": "low", "detail": "Aucune détection"})

    # ClamAV
    clam = scanners.get("clamav", {})
    if clam.get("infected"):
        detections.append({"scanner": "ClamAV", "severity": "high",
                           "detail": f"Signature: {clam.get('signature', 'N/A')}"})
    elif clam.get("error"):
        detections.append({"scanner": "ClamAV", "severity": "info", "detail": clam["error"]})
    else:
        detections.append({"scanner": "ClamAV", "severity": "low", "detail": "Aucune détection"})

    # Analyse statique
    static = scanners.get("static", {})
    warns = []
    if static.get("entropy", 0) > 7.2:
        warns.append(f"Entropie élevée ({static['entropy']:.2f})")
    if static.get("suspicious_strings"):
        warns.append(f"{len(static['suspicious_strings'])} chaînes suspectes")
    if static.get("suspicious_sections"):
        warns.append(f"Sections suspectes: {', '.join(static['suspicious_sections'])}")
    detections.append({"scanner": "Analyse statique",
                       "severity": "medium" if warns else "low",
                       "detail": " | ".join(warns) if warns else "Aucune anomalie"})

    return {
        "verdict":    verdict,
        "score":      score,
        "color":      SEVERITY_COLORS.get(verdict, "#9E9E9E"),
        "icon":       SEVERITY_ICONS.get(verdict, "⚪"),
        "filename":   report.get("filename", "Inconnu"),
        "size_bytes": report.get("size_bytes", 0),
        "hashes":     report.get("hashes", {}),
        "file_type":  static.get("file_type", "Inconnu"),
        "detections": detections,
    }