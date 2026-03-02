import json
import logging
import sqlite3
import threading
import time
from pathlib import Path

logger = logging.getLogger("database")


class Database:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._path = str(db_path)
        self._lock = threading.Lock()
        self._init()

    def _conn(self):
        conn = sqlite3.connect(self._path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self):
        with self._conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    download_id  TEXT PRIMARY KEY,
                    filename     TEXT,
                    url          TEXT,
                    verdict      TEXT,
                    score        INTEGER,
                    size_bytes   INTEGER,
                    report_json  TEXT,
                    created_at   REAL,
                    completed_at REAL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_created ON scans(created_at DESC)")
            conn.commit()
        logger.info(f"Base de données initialisée : {self._path}")

    def save_scan(self, download_id: str, filename: str, url: str,
                  report: dict, created_at: float):
        with self._lock:
            with self._conn() as conn:
                conn.execute("""
                    INSERT OR REPLACE INTO scans
                        (download_id, filename, url, verdict, score, size_bytes,
                         report_json, created_at, completed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    download_id,
                    filename,
                    url,
                    report.get("verdict", "UNKNOWN"),
                    report.get("score", 0),
                    report.get("size_bytes", 0),
                    json.dumps(report),
                    created_at,
                    time.time(),
                ))
                conn.commit()

    def get_history(self, limit: int = 100) -> list:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT download_id, filename, url, verdict, score,
                       size_bytes, created_at, completed_at
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, download_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE download_id = ?", (download_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["report"] = json.loads(d.pop("report_json", "{}"))
        return d

    def delete_scan(self, download_id: str):
        with self._lock:
            with self._conn() as conn:
                conn.execute("DELETE FROM scans WHERE download_id = ?", (download_id,))
                conn.commit()

    def stats(self) -> dict:
        with self._conn() as conn:
            row = conn.execute("""
                SELECT
                    COUNT(*) as total,
                    SUM(CASE WHEN verdict='CLEAN'      THEN 1 ELSE 0 END) as clean,
                    SUM(CASE WHEN verdict='SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious,
                    SUM(CASE WHEN verdict='MALICIOUS'  THEN 1 ELSE 0 END) as malicious
                FROM scans
            """).fetchone()
        return dict(row)