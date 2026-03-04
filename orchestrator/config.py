import os
from pathlib import Path

class Settings:
    HOST              = os.getenv("HOST",              "127.0.0.1")
    PORT              = int(os.getenv("PORT",          "8765"))
    SANDBOX_IMAGE     = os.getenv("SANDBOX_IMAGE",     "secure-sandbox:latest")
    EGRESS_NETWORK    = os.getenv("EGRESS_NETWORK",    "sandbox_egress")
    TMPFS_SIZE        = os.getenv("TMPFS_SIZE",        "256m")
    CONTAINER_MEM_LIMIT  = os.getenv("CONTAINER_MEM_LIMIT",  "1g")   # augmenté de 512m → 1g
    CONTAINER_CPU_PERIOD = int(os.getenv("CONTAINER_CPU_PERIOD", "100000"))
    CONTAINER_CPU_QUOTA  = int(os.getenv("CONTAINER_CPU_QUOTA", "50000"))
    CONTAINER_TIMEOUT    = int(os.getenv("CONTAINER_TIMEOUT",   "600"))
    MAX_FILE_SIZE        = int(os.getenv("MAX_FILE_SIZE",       str(200 * 1024 * 1024)))
    VT_API_KEY        = os.getenv("VT_API_KEY",   "")
    HA_API_KEY        = os.getenv("HA_API_KEY",   "")
    MB_API_KEY        = os.getenv("MB_API_KEY",   "")
    GSB_API_KEY       = os.getenv("GSB_API_KEY",  "")
    GSB_API_KEY       = os.getenv("GSB_API_KEY",  "")
    DOMAIN_WHITELIST  = [d.strip() for d in os.getenv("DOMAIN_WHITELIST", "").split(",") if d.strip()]
    DB_PATH           = Path(os.getenv("DB_PATH", str(Path.home() / ".securedownload" / "history.db")))

settings = Settings()