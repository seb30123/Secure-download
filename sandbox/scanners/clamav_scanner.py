import logging, subprocess
logger = logging.getLogger("clamav_scanner")


class ClamAVScanner:
    def scan(self, path: str) -> dict:
        try:
            r = subprocess.run(
                ["clamscan", "--no-summary", "--infected", path],
                capture_output=True, timeout=120)
            out = r.stdout.decode(errors="replace").strip()
            if r.returncode == 0:
                return {"infected": False}
            if r.returncode == 1:
                virus = ""
                if "FOUND" in out:
                    virus = out.split(":")[-1].strip().replace(" FOUND", "")
                return {"infected": True, "virus_name": virus, "output": out}
            return {"infected": False,
                    "error": f"clamscan exit {r.returncode}: {r.stderr.decode(errors='replace')[:200]}"}
        except FileNotFoundError:
            return {"infected": False, "error": "ClamAV non installé"}
        except subprocess.TimeoutExpired:
            return {"infected": False, "error": "Timeout ClamAV (120s)"}
        except Exception as e:
            return {"infected": False, "error": str(e)}