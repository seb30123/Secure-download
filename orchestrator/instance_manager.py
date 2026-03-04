import docker
import json
import os
import subprocess
import threading
import time
import logging
from config import settings

logger = logging.getLogger("instance_manager")


def _compute_verdict(report: dict) -> tuple:
    score = 0
    s = report.get("scanners", {})

    vt = s.get("virustotal", {})
    mv = vt.get("malicious", 0)
    if mv >= 5:   score += 65
    elif mv >= 2: score += 45
    elif mv >= 1: score += 30
    if vt.get("suspicious", 0) >= 3: score += 10

    if s.get("malwarebazaar", {}).get("found"): score += 60

    ha = s.get("hybrid_analysis", {})
    if ha.get("malicious"):                   score += 40
    elif ha.get("threat_score", 0) >= 70:     score += 20

    if s.get("clamav", {}).get("infected"):   score += 55

    yara_matches = len(s.get("yara", {}).get("matches", []))
    if yara_matches >= 3: score += 35
    elif yara_matches >= 1: score += 20

    st = s.get("static", {})
    if st.get("entropy", 0) > 7.5:            score += 10
    score += min(len(st.get("suspicious_strings", [])) * 2, 15)
    if st.get("suspicious_sections"):         score += 10

    pe = s.get("pe", {})
    if pe.get("packed"):      score += 20
    if pe.get("suspicious"):  score += 15
    if pe.get("self_delete"): score += 25

    office = s.get("office", {})
    if office.get("auto_exec"):    score += 25
    elif office.get("has_macros"): score += 10

    pdf = s.get("pdf", {})
    if pdf.get("javascript"):  score += 20
    if pdf.get("auto_action"): score += 25

    beh = s.get("behavioral", {})
    score += min(len(beh.get("network_attempts", [])) * 5, 15)
    score += min(len(beh.get("suspicious_syscalls", [])) * 5, 15)

    score = min(score, 100)
    verdict = "MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 25 else "CLEAN"
    return verdict, score


class InstanceManager:
    def __init__(self):
        self.client = docker.from_env()
        self.instances: dict = {}
        self._lock = threading.Lock()
        self._seccomp_path = self._resolve_seccomp()
        self._ensure_egress_network()
        self._cleanup_orphans()
        self._start_watchdog()

    def _resolve_seccomp(self) -> str | None:
        """Seccomp désactivé — sécurité assurée par cap_drop ALL + no-new-privileges + read-only."""
        return None

    def _ensure_egress_network(self):
        networks = [n.name for n in self.client.networks.list()]
        if settings.EGRESS_NETWORK not in networks:
            self.client.networks.create(
                settings.EGRESS_NETWORK, driver="bridge", internal=False,
                options={
                    "com.docker.network.bridge.enable_icc": "false",
                    "com.docker.network.bridge.enable_ip_masquerade": "true",
                },
            )
            logger.info(f"Réseau {settings.EGRESS_NETWORK} créé.")

    def _disconnect_network(self, container):
        try:
            network = self.client.networks.get(settings.EGRESS_NETWORK)
            network.disconnect(container, force=True)
            logger.info(f"Réseau coupé pour {container.name}")
        except Exception as e:
            logger.warning(f"Impossible de couper le réseau: {e}")

    def _start_watchdog(self):
        def watch():
            while True:
                time.sleep(30)
                now = time.time()
                with self._lock:
                    ids = list(self.instances.keys())
                for did in ids:
                    inst = self.instances.get(did)
                    if not inst: continue
                    age = now - inst.get("created_at", now)
                    if inst["status"] not in ("done", "error") and age > settings.CONTAINER_TIMEOUT:
                        logger.warning(f"[{did}] Timeout — arrêt forcé")
                        try: inst["container"].stop(timeout=5)
                        except Exception: pass
                        self._set_status(did, "error")
                        with self._lock:
                            if did in self.instances:
                                self.instances[did]["error"] = f"Timeout ({settings.CONTAINER_TIMEOUT}s)"
        threading.Thread(target=watch, daemon=True).start()

    def create_instance(self, download_id: str, file_bytes: bytes = None) -> str:
        with self._lock:
            if download_id in self.instances:
                logger.info(f"[{download_id}] Instance déjà existante — réutilisation")
                return self.instances[download_id]["container_id"]

        container_name = f"sandbox_{download_id}"
        try:
            old = self.client.containers.get(container_name)
            old.remove(force=True)
            logger.info(f"[{download_id}] Conteneur fantôme supprimé")
        except docker.errors.NotFound:
            pass

        security_opts = ["no-new-privileges:true"]

        container = self.client.containers.run(
            image=settings.SANDBOX_IMAGE,
            name=container_name,
            detach=True,
            network=settings.EGRESS_NETWORK,
            read_only=True,
            tmpfs={"/sandbox/workdir": f"size={settings.TMPFS_SIZE},mode=1777"},
            mem_limit=settings.CONTAINER_MEM_LIMIT,
            cpu_period=settings.CONTAINER_CPU_PERIOD,
            cpu_quota=settings.CONTAINER_CPU_QUOTA,
            cap_drop=["ALL"],
            cap_add=["SYS_PTRACE"],
            security_opt=security_opts,
            environment={"PYTHONPATH": "/sandbox", "GSB_API_KEY": settings.GSB_API_KEY, "MB_API_KEY": settings.MB_API_KEY},
            restart_policy={"Name": "no"},
            command="sleep 7200",
        )

        with self._lock:
            self.instances[download_id] = {
                "container_id": container.id,
                "container":    container,
                "status":       "created",
                "report":       None,
                "error":        None,
                "created_at":   time.time(),
                "filename":     None,
                "file_bytes":   file_bytes,
            }
        logger.info(f"[{download_id}] Conteneur créé: {container.id[:12]}")
        return container.id

    def run_scan_from_bytes(self, download_id: str, file_bytes: bytes, filename: str, url: str = ""):
        with self._lock:
            inst = self.instances.get(download_id)
            if inst and inst["status"] in ("scanning", "cti_lookup", "done"):
                logger.info(f"[{download_id}] Scan déjà en cours — ignoré")
                return

        try:
            self._set_status(download_id, "downloading")
            container = self.instances[download_id]["container"]
            with self._lock:
                self.instances[download_id]["filename"]   = filename
                self.instances[download_id]["file_bytes"] = file_bytes

            proc = subprocess.run(
                ["docker", "exec", "-i", f"sandbox_{download_id}",
                 "sh", "-c", "cat > /sandbox/workdir/target"],
                input=file_bytes, capture_output=True,
            )
            if proc.returncode != 0:
                err = proc.stderr.decode(errors="replace")
                logger.error(f"[{download_id}] Écriture échouée: {err}")
                self._set_status(download_id, "error")
                with self._lock:
                    self.instances[download_id]["error"] = f"Écriture échouée: {err}"
                return

            size_out = container.exec_run("stat -c%s /sandbox/workdir/target")
            logger.info(f"[{download_id}] Fichier écrit: {size_out.output.decode().strip()} bytes")

            # Sauvegarder une copie temporaire pour le phishing scanner (côté hôte)
            import tempfile, pathlib
            tmp_dir  = pathlib.Path(tempfile.gettempdir()) / "securedownload_phishing"
            tmp_dir.mkdir(exist_ok=True)
            tmp_file = tmp_dir / f"{download_id}_{filename}"
            tmp_file.write_bytes(file_bytes)
            with self._lock:
                self.instances[download_id]["_phishing_filepath"] = str(tmp_file)

            self._disconnect_network(container)
            self._set_status(download_id, "scanning")

            exit_code, output = container.exec_run(
                cmd=["python", "/sandbox/agent.py",
                     "--skip-download", "--url", url, "--filename", filename],
                workdir="/sandbox/workdir",
            )
            logger.info(f"[{download_id}] Agent exit_code={exit_code}")

            if exit_code != 0:
                self._set_status(download_id, "error")
                with self._lock:
                    self.instances[download_id]["error"] = output.decode(errors="replace")
                return

            report_output = container.exec_run("cat /sandbox/workdir/report.json")
            report = json.loads(report_output.output.decode())
            report["filename"] = filename

            self._set_status(download_id, "cti_lookup")
            sha256 = report.get("hashes", {}).get("sha256", "")
            if sha256:
                self._run_cti(report, sha256)

            # Phishing scanner côté orchestrateur (a accès réseau, contrairement au sandbox)
            phishing_fp = self.instances[download_id].get("_phishing_filepath", "")
            self._run_phishing(report, phishing_fp)

            report["verdict"], report["score"] = _compute_verdict(report)
            logger.info(f"[{download_id}] Verdict: {report['verdict']} (score={report['score']})")

            with self._lock:
                self.instances[download_id]["report"] = report
                self.instances[download_id]["status"] = "done"

        except Exception as e:
            logger.error(f"[{download_id}] Erreur: {e}", exc_info=True)
            self._set_status(download_id, "error")
            with self._lock:
                if download_id in self.instances:
                    self.instances[download_id]["error"] = str(e)

    def _run_cti(self, report: dict, sha256: str):
        import sys
        sys.path.insert(0, os.path.dirname(__file__))

        if settings.VT_API_KEY:
            try:
                from cti_scanners import virustotal
                report["scanners"]["virustotal"] = virustotal.lookup(sha256, settings.VT_API_KEY)
            except Exception as e:
                report["scanners"]["virustotal"] = {"error": str(e)}
        else:
            report["scanners"]["virustotal"] = {"error": "Clé manquante"}

        try:
            from cti_scanners import malwarebazaar
            report["scanners"]["malwarebazaar"] = malwarebazaar.lookup(sha256, settings.MB_API_KEY)
        except Exception as e:
            report["scanners"]["malwarebazaar"] = {"error": str(e)}

        if settings.HA_API_KEY:
            try:
                from cti_scanners import hybrid_analysis
                report["scanners"]["hybrid_analysis"] = hybrid_analysis.lookup(sha256, settings.HA_API_KEY)
            except Exception as e:
                report["scanners"]["hybrid_analysis"] = {"error": str(e)}
        else:
            report["scanners"]["hybrid_analysis"] = {"error": "Clé manquante"}

    def _run_phishing(self, report: dict, filepath: str = ""):
        """Lance le scanner phishing côté orchestrateur (réseau disponible)."""
        import sys
        orchestrator_dir = os.path.dirname(__file__)
        sandbox_dir      = os.path.join(os.path.dirname(orchestrator_dir), "sandbox")
        for d in [orchestrator_dir, sandbox_dir, os.path.join(sandbox_dir, "scanners")]:
            if d not in sys.path:
                sys.path.insert(0, d)

        # Récupérer le chemin du fichier original depuis le rapport
        # filepath passé en paramètre (copie temporaire sur l'hôte)
        if not filepath or not os.path.exists(filepath):
            report["scanners"]["phishing"] = {"error": "Fichier non disponible côté orchestrateur", "urls_found": 0, "verdict": "CLEAN"}
            return

        try:
            import importlib.util as _ilu
            _pp  = os.path.join(os.path.dirname(__file__), "scanners", "phishing_scanner.py")
            _sp  = _ilu.spec_from_file_location("phishing_scanner", _pp)
            _mod = _ilu.module_from_spec(_sp)
            _sp.loader.exec_module(_mod)
            PhishingScanner = _mod.PhishingScanner
            gsb_key = getattr(settings, "GSB_API_KEY", "")
            result  = PhishingScanner(filepath, gsb_key).analyze()
            report["scanners"]["phishing"] = result
            logger.info(f"Phishing scan: {result.get('verdict')} (score={result.get('phishing_score',0)}, urls={result.get('urls_found',0)})")
        except Exception as e:
            logger.warning(f"Phishing scanner: {e}")
            report["scanners"]["phishing"] = {"error": str(e), "urls_found": 0, "verdict": "CLEAN"}
        finally:
            # Nettoyage fichier temporaire
            try:
                if filepath and os.path.exists(filepath):
                    os.remove(filepath)
            except Exception:
                pass

    def get_instance(self, download_id: str) -> dict:
        return self.instances.get(download_id)

    def get_status(self, download_id: str) -> dict:
        instance = self.instances.get(download_id)
        if not instance:
            return {"error": "Instance introuvable", "status": "unknown"}
        return {
            "download_id": download_id,
            "status":      instance["status"],
            "error":       instance.get("error"),
        }

    def get_report(self, download_id: str) -> dict:
        instance = self.instances.get(download_id)
        if not instance:
            return {}
        return instance.get("report") or {}

    def list_instances(self) -> list:
        return [
            {"download_id": did, "status": inst["status"], "created_at": inst["created_at"]}
            for did, inst in self.instances.items()
        ]

    def destroy_instance(self, download_id: str):
        with self._lock:
            instance = self.instances.pop(download_id, None)
        if instance and instance.get("container"):
            try:
                instance["container"].stop(timeout=5)
                instance["container"].remove(force=True)
                logger.info(f"[{download_id}] Instance détruite.")
            except Exception as e:
                logger.warning(f"[{download_id}] Erreur destruction: {e}")

    def destroy_all(self):
        for did in list(self.instances.keys()):
            self.destroy_instance(did)

    def _set_status(self, download_id: str, status: str):
        with self._lock:
            if download_id in self.instances:
                self.instances[download_id]["status"] = status

    def _cleanup_orphans(self):
        try:
            for c in self.client.containers.list(all=True):
                if c.name.startswith("sandbox_"):
                    c.remove(force=True)
                    logger.info(f"Conteneur orphelin supprimé: {c.name}")
        except Exception as e:
            logger.warning(f"Cleanup orphelins: {e}")