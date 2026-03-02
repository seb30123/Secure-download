import json, logging, subprocess
logger = logging.getLogger("metadata_analyzer")

FIELDS = ["FileType","MIMEType","FileSize","CreateDate","ModifyDate",
          "Author","Creator","Producer","Software","Comment","Title",
          "Subject","Keywords","OriginalFilename","GPSLatitude","GPSLongitude"]

class MetadataAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        result = {}
        try:
            proc = subprocess.run(["exiftool", "-json", "-n", self.path],
                                  capture_output=True, timeout=20)
            if proc.returncode == 0:
                data = json.loads(proc.stdout.decode(errors="replace"))
                if data:
                    meta = data[0]
                    for k in FIELDS:
                        if k in meta:
                            result[k] = str(meta[k])[:200]
                    author = meta.get("Author", meta.get("Creator", ""))
                    if author.lower() in ("user","admin","test","default","unknown"):
                        result["suspicious_author"] = True
        except FileNotFoundError:
            result["error"] = "exiftool non installé"
        except Exception as e:
            result["error"] = str(e)
        return result