import requests
from typing import Optional


class OrchestratorClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8765"):
        self.base = base_url
        self.session = requests.Session()
        self.session.timeout = 10

    def health(self) -> bool:
        try:
            r = self.session.get(f"{self.base}/health")
            return r.status_code == 200
        except Exception:
            return False

    def list_instances(self) -> list:
        try:
            r = self.session.get(f"{self.base}/instances")
            return r.json().get("instances", [])
        except Exception:
            return []

    def get_status(self, download_id: str) -> dict:
        r = self.session.get(f"{self.base}/status/{download_id}")
        return r.json()

    def get_report(self, download_id: str) -> dict:
        r = self.session.get(f"{self.base}/report/{download_id}")
        return r.json()

    def extract(self, download_id: str, destination: Optional[str] = None) -> dict:
        body = {}
        if destination:
            body["destination"] = destination
        r = self.session.post(
            f"{self.base}/extract/{download_id}",
            json=body,
        )
        return r.json()

    def destroy(self, download_id: str) -> dict:
        r = self.session.delete(f"{self.base}/destroy/{download_id}")
        return r.json()