import json, logging, subprocess
logger = logging.getLogger("office_analyzer")

class OfficeAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        result = {"has_macros": False, "suspicious": False, "auto_exec": False,
                  "macros": [], "iocs": [], "dde": False}
        try:
            proc = subprocess.run(["olevba", "--json", self.path],
                                  capture_output=True, timeout=30)
            if proc.returncode in (0, 1):
                try:
                    data = json.loads(proc.stdout.decode(errors="replace"))
                    if data.get("macros"):
                        result["has_macros"] = True
                        result["macros"] = [
                            {"stream": m.get("stream_path",""),
                             "snippet": m.get("code","")[:200]}
                            for m in data["macros"]
                        ]
                    analysis = data.get("analysis", {})
                    result["iocs"] = [i.get("value","") for i in analysis.get("IOCs",[])[:20]]
                    if analysis.get("AutoExec"):
                        result["auto_exec"] = True; result["suspicious"] = True
                    if analysis.get("Suspicious"):
                        result["suspicious"] = True
                except json.JSONDecodeError:
                    out = proc.stdout.decode(errors="replace")
                    if "AutoOpen" in out or "Document_Open" in out:
                        result["has_macros"] = True
                        result["auto_exec"]  = True
                        result["suspicious"] = True
                    elif "Sub " in out or "Function " in out:
                        result["has_macros"] = True
        except FileNotFoundError:
            result["error"] = "olevba non installé"
        except Exception as e:
            result["error"] = str(e)
        try:
            proc = subprocess.run(["msodde", self.path],
                                  capture_output=True, timeout=20)
            if b"DDEAUTO" in proc.stdout or b"DDE" in proc.stdout:
                result["dde"] = True; result["suspicious"] = True
        except Exception: pass
        return result