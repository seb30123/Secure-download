import logging, os, re, subprocess, tempfile
logger = logging.getLogger("behavioral")

NETWORK  = {"connect","bind","listen","accept","sendto","recvfrom","socket","sendmsg","recvmsg"}
FILES    = {"unlink","rename","chmod","chown","mkdir"}
PROCESS  = {"execve","fork","clone","ptrace","kill","prctl"}


class BehavioralAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        result = {"ran": False, "network_attempts": [], "file_operations": [],
                  "process_operations": [], "suspicious_syscalls": []}
        strace_out = tempfile.mktemp(suffix=".strace")
        try:
            subprocess.run(
                ["strace", "-f", "-e", "trace=network,file,process",
                 "-o", strace_out, "-T", "timeout", "5", self.path],
                capture_output=True, timeout=10)
            result["ran"] = True
        except subprocess.TimeoutExpired:
            result["ran"] = True
        except Exception as e:
            result["strace_error"] = str(e); return result

        try:
            if os.path.exists(strace_out):
                with open(strace_out, "r", errors="replace") as f:
                    lines = f.readlines()
                for line in lines:
                    m = re.match(r"^\d+\s+(\w+)\(", line)
                    if not m: continue
                    sc = m.group(1)
                    if sc in NETWORK:
                        am = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', line)
                        result["network_attempts"].append(am.group(1) if am else "unknown")
                    if sc in FILES:
                        pm = re.search(r'"([^"]+)"', line)
                        if pm: result["file_operations"].append(f"{sc}({pm.group(1)})")
                    if sc in PROCESS:
                        result["process_operations"].append(sc)
                        result["suspicious_syscalls"].append(sc)
                for k in ("network_attempts","file_operations","process_operations","suspicious_syscalls"):
                    result[k] = list(dict.fromkeys(result[k]))[:20]
        except Exception as e:
            result["parse_error"] = str(e)
        finally:
            try: os.unlink(strace_out)
            except Exception: pass
        return result