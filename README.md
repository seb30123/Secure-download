# 🔒 SecureDownload v2.0

> Automatic antivirus & phishing analysis for every file you download — before you open it.

![Version](https://img.shields.io/badge/version-2.0-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![Firefox](https://img.shields.io/badge/Firefox-MV2-orange)
![Chrome](https://img.shields.io/badge/Chrome%2FEdge-MV3-green)
![Docker](https://img.shields.io/badge/sandbox-Docker-blue)

---

## Overview

SecureDownload intercepts every file download in your browser, routes it through an isolated Docker sandbox, and runs a full multi-engine analysis. The verdict appears in a popup in real time — before the file ever touches your Downloads folder.

```
Browser Extension
      |
      v
FastAPI Orchestrator (localhost:8765)
      |
      +-- Docker Sandbox (no network, tmpfs, seccomp)
      |       +-- ClamAV
      |       +-- YARA (734 rules)
      |       +-- PE / Office / PDF / Archive analyzers
      |       +-- Static analysis (entropy, strings)
      |       +-- Behavioral (strace)
      |
      +-- CTI & Phishing (orchestrator side, network available)
              +-- VirusTotal
              +-- MalwareBazaar
              +-- HybridAnalysis
              +-- Phishing (Google Safe Browsing + OpenPhish + heuristics)
```

---

## Requirements

| Component | Version | Notes |
|---|---|---|
| Python | 3.11+ | With venv |
| Docker | 24+ | Docker Desktop on Windows |
| Firefox | Any | MV2 — `about:debugging` |
| Chrome / Edge | Any | MV3 — `chrome://extensions` |
| Git | Any | For YARA rules update |

---

## Installation

### Linux / Kali

```bash
# 1. Clone
cd /home/kali
git clone https://github.com/your-repo/securedownload.git secure_download1
cd secure_download1

# 2. Download YARA rules + update ClamAV DB
./update_sandbox.sh

# 3. Build Docker sandbox image
docker build -t secure-sandbox:latest sandbox/

# 4. Install Python dependencies
python3 -m venv venv
source venv/bin/activate
pip install fastapi "uvicorn[standard]" docker requests python-magic \
            pefile oletools PyMuPDF python-dotenv

# 5. Launch
./launch.sh
```

Orchestrator runs at **http://localhost:8765**

### Windows

Run in PowerShell as Administrator:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
cd C:\SecureDownload\windows
.\install.ps1
```

The script automatically installs Python 3.11, Git, NSSM, builds the Docker image, and registers SecureDownload as a Windows service with auto-start.

```powershell
# Service management
.\windows\manage_service.ps1 -Action start|stop|restart|status|logs|update
```

---

## Browser Extension

### Firefox
1. Open `about:debugging` -> **This Firefox** -> **Load Temporary Add-on**
2. Select `extension/manifest.json`

### Chrome / Edge
1. Open `chrome://extensions` (or `edge://extensions`)
2. Enable **Developer Mode** (top right)
3. Click **Load unpacked** -> select the `extension_chrome/` folder

### Dashboard
Click the extension icon to open the dashboard. Enter API keys, manage the domain whitelist, and view scan history from there.

---

## Scanners

| Scanner | Runs in | Description |
|---|---|---|
| **ClamAV** | Sandbox | 8M+ signatures, recursive directory scan |
| **YARA** | Sandbox | 734 rules — APT, ransomware, packers, shellcode, offensive tools |
| **PE / EXE** | Sandbox | Imports, packing detection, compilation date |
| **Office** | Sandbox | VBA macros, auto-exec, IOC extraction via olevba |
| **PDF** | Sandbox | Embedded JS, auto-action, XFA forms, embedded files |
| **Static** | Sandbox | Entropy (>7.5 = packed/encrypted), suspicious strings |
| **Archive** | Sandbox | ZIP/RAR/7z/TAR — recursive extraction, zip bomb protection |
| **Behavioral** | Sandbox | strace-based syscall tracing |
| **Metadata** | Sandbox | Author, GPS, software, creation date via ExifTool |
| **VirusTotal** | Orchestrator | 70+ AV engines — *API key required* |
| **MalwareBazaar** | Orchestrator | SHA256 against known malware hashes — *free key at auth.abuse.ch* |
| **HybridAnalysis** | Orchestrator | Cloud sandbox verdict — *API key required* |
| **Phishing** | Orchestrator | Google Safe Browsing + OpenPhish + brand impersonation + typosquatting |

---

## Supported File Types

ClamAV and YARA apply to **every file** without exception. Specialized scanners are layered on top.

### Executables
`.exe` `.dll` `.scr` `.com` `.pif` `.elf` `.msi` `.apk` `.jar`

### Office Documents
`.doc` `.docm` `.docx` `.dotx` `.xls` `.xlsm` `.xlsx` `.xltx`
`.ppt` `.pptm` `.pptx` `.potx` `.odt` `.ods` `.odp`

### PDF
`.pdf` — JavaScript, auto-action, embedded files, XFA forms

### Archives
`.zip` `.rar` `.7z` `.tar` `.gz` `.bz2` `.xz` `.tgz`
Recursive scan · Max 200 files · Max 500 MB uncompressed · Depth 2

### Scripts
`.ps1` `.bat` `.cmd` `.vbs` `.js` `.jse` `.wsf` `.wsh`
`.py` `.rb` `.pl` `.sh` `.hta` `.cpl` `.lnk`

### Web & Data
`.html` `.htm` `.svg` `.xml` `.json` `.csv`

### Everything else
Any unrecognized binary -> ClamAV + YARA + entropy analysis

---

## Verdicts & Scoring

| Verdict | Score | Meaning |
|---|---|---|
| ✅ **CLEAN** | 0 – 24 | No threats detected. Safe to open. |
| ⚠️ **SUSPICIOUS** | 25 – 59 | Unusual indicators. Review before opening. |
| 🚨 **MALICIOUS** | 60 – 100 | Threat confirmed. File blocked. |

Score is computed by aggregating signals across all scanners:

```
ClamAV infected            +55
YARA rule match            +10 per rule (capped)
VirusTotal detections      +5 per engine (capped at +30)
PE: packed                 +20
PE: suspicious imports     +15
Office: auto-exec macro    +25
PDF: JavaScript            +20
Phishing score             up to +40
Behavioral: suspicious     up to +30
```

---

## API Keys

All optional. Keys are entered from the dashboard Config tab and stored locally in SQLite. Never sent anywhere except their respective API endpoints.

| Service | Cost | URL |
|---|---|---|
| VirusTotal | Free (500 req/day) | https://www.virustotal.com |
| MalwareBazaar | Free | https://auth.abuse.ch |
| HybridAnalysis | Free (200 req/day) | https://www.hybrid-analysis.com |
| Google Safe Browsing | Free (10k req/day) | https://console.cloud.google.com |

---

## Sandbox Security

- Network disabled during scan (`docker network disconnect`)
- Filesystem mounted as **tmpfs** (in-memory, wiped after scan)
- **seccomp** profile restricts dangerous syscalls
- All Linux capabilities dropped except `SYS_PTRACE` (for strace)
- Container auto-destroyed after scan (timeout: 600s)
- Zip bomb protection: max 200 files · 500 MB uncompressed · depth 2

---

## Updating Rules & Signatures

### Linux
```bash
cd /home/kali/secure_download1
./update_sandbox.sh
docker build -t secure-sandbox:latest sandbox/
fuser -k -n tcp 8765 2>/dev/null; ./launch.sh
```

### Windows
```powershell
.\windows\manage_service.ps1 -Action update
```

`update_sandbox.sh` pulls the latest [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) YARA rules (734 rules) and updates the ClamAV database via `freshclam`.

---

## Project Structure

```
secure_download1/
+-- orchestrator/
|   +-- main.py                  # API endpoints (/upload, /report, /config, /health)
|   +-- instance_manager.py      # Docker lifecycle + scanner orchestration
|   +-- config.py                # Settings and API keys
|   +-- database.py              # SQLite history + config persistence
|   +-- cti_scanners/            # VirusTotal, MalwareBazaar, HybridAnalysis
|   +-- scanners/                # Phishing scanner (network access)
+-- sandbox/
|   +-- Dockerfile
|   +-- agent.py                 # Analysis script inside the container
|   +-- scanners/                # ClamAV, YARA, PE, Office, PDF, static, archive, behavioral
|   +-- rules/                   # 734 YARA rules (Neo23x0/signature-base)
+-- extension/                   # Firefox MV2 extension
+-- extension_chrome/            # Chrome / Edge MV3 extension
+-- windows/                     # Windows installer + service scripts
+-- launch.sh                    # Linux launcher
+-- update_sandbox.sh            # Updates YARA rules + ClamAV DB
+-- .env                         # API keys and configuration
```

---

## Current Limitations

- No dynamic execution (file is not run — strace only traces the analyzer process)
- No phishing detection inside images (fake QR codes, screenshots)
- Files downloaded before extension install are not retroactively scanned
- YARA may produce false positives on legitimate pentest/dev tools
- Archives over 500 MB uncompressed are rejected

---

## License

sebbrg360