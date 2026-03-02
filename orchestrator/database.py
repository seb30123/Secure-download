"""
Persistance de l'historique des scans en SQLite.
Survit aux redémarrages de l'orchestrateur.
"""
import json
import logging
import sqlite3
import time
from pathlib import Path

from config import settings

logger = logging.getLogger("database")


def _conn() -> sqlite3.Connection:
    settings.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(settings.DB_PATH))
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with _conn() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                download_id TEXT PRIMARY KEY,
                filename    TEXT,
                url         TEXT,
                verdict     TEXT,
                score       INTEGER,
                size_bytes  INTEGER,
                file_type   TEXT,
                scanned_at  TEXT,
                report_json TEXT
            )
        """)
        # Migrations : ajouter les colonnes manquantes si la table existe déjà
        existing = [row[1] for row in c.execute("PRAGMA table_info(scans)").fetchall()]
        migrations = [
            ("file_type",   "ALTER TABLE scans ADD COLUMN file_type TEXT"),
            ("size_bytes",  "ALTER TABLE scans ADD COLUMN size_bytes INTEGER"),
            ("report_json", "ALTER TABLE scans ADD COLUMN report_json TEXT"),
            ("scanned_at",  "ALTER TABLE scans ADD COLUMN scanned_at TEXT"),
        ]
        for col, sql in migrations:
            if col not in existing:
                c.execute(sql)
                logger.info(f"Migration DB : colonne {col} ajoutée")
        c.commit()
    logger.info(f"Base de données initialisée : {settings.DB_PATH}")


def save_scan(download_id: str, filename: str, url: str,
              verdict: str, score: int, size_bytes: int,
              file_type: str, report: dict):
    scanned_at = time.strftime("%Y-%m-%d %H:%M:%S")
    with _conn() as c:
        c.execute("""
            INSERT OR REPLACE INTO scans
              (download_id, filename, url, verdict, score, size_bytes, file_type, scanned_at, report_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            download_id, filename, url, verdict, score,
            size_bytes, file_type, scanned_at,
            json.dumps(report, ensure_ascii=False)
        ))
        c.commit()
    logger.info(f"[{download_id}] Scan sauvegardé en DB (verdict={verdict})")


def get_history(limit: int = 200) -> list:
    with _conn() as c:
        rows = c.execute("""
            SELECT download_id, filename, url, verdict, score,
                   size_bytes, file_type, scanned_at
            FROM scans
            ORDER BY scanned_at DESC
            LIMIT ?
        """, (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_report(download_id: str) -> dict | None:
    with _conn() as c:
        row = c.execute(
            "SELECT report_json FROM scans WHERE download_id = ?",
            (download_id,)
        ).fetchone()
    if row and row["report_json"]:
        return json.loads(row["report_json"])
    return None


def get_stats() -> dict:
    with _conn() as c:
        total      = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        clean      = c.execute("SELECT COUNT(*) FROM scans WHERE verdict='CLEAN'").fetchone()[0]
        suspicious = c.execute("SELECT COUNT(*) FROM scans WHERE verdict='SUSPICIOUS'").fetchone()[0]
        malicious  = c.execute("SELECT COUNT(*) FROM scans WHERE verdict='MALICIOUS'").fetchone()[0]
    return {"total": total, "clean": clean, "suspicious": suspicious, "malicious": malicious}


def delete_scan(download_id: str):
    with _conn() as c:
        c.execute("DELETE FROM scans WHERE download_id = ?", (download_id,))
        c.commit()


def clear_all():
    with _conn() as c:
        c.execute("DELETE FROM scans")
        c.commit()


# ── Config persistante ────────────────────────────────────────────────────────

def init_config_table(c):
    c.execute("""
        CREATE TABLE IF NOT EXISTS config (
            key   TEXT PRIMARY KEY,
            value TEXT
        )
    """)

def save_config(key: str, value: str):
    with _conn() as c:
        init_config_table(c)
        c.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (key, value))
        c.commit()

def load_config(key: str, default: str = "") -> str:
    try:
        with _conn() as c:
            init_config_table(c)
            row = c.execute("SELECT value FROM config WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default
    except Exception:
        return default