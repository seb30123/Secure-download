# 🔍 SecureDownload

Extension Firefox qui **intercepte automatiquement chaque téléchargement**, l'analyse dans un sandbox Docker isolé, puis affiche le verdict avant de laisser l'utilisateur décider de conserver ou non le fichier.

---

## Fonctionnement

```
Clic télécharger → Extension intercepte → Popup immédiate (spinner)
→ Upload vers orchestrateur → Sandbox Docker isolé
→ Analyse locale (ClamAV · YARA · PE · Office · PDF · Entropie · Métadonnées)
→ Requêtes CTI (VirusTotal · MalwareBazaar · HybridAnalysis)
→ Verdict CLEAN / SUSPICIOUS / MALICIOUS + score 0-100
→ Téléchargement autorisé ou bloqué
```

---

## Architecture

```
secure_download1/
├── extension/              # Extension Firefox (MV2)
│   ├── manifest.json
│   ├── background.js       # Interception + upload chunked
│   ├── icons/
│   └── popup/
│       ├── scan.html/js    # Popup d'analyse
│       ├── dashboard.html/js  # Config + stats
│       └── history.html/js    # Historique des scans
│
├── orchestrator/           # API FastAPI
│   ├── main.py             # Endpoints REST
│   ├── instance_manager.py # Gestion des conteneurs Docker
│   ├── config.py           # Configuration
│   └── cti_scanners/       # VirusTotal, MalwareBazaar, HybridAnalysis
│
├── sandbox/                # Image Docker isolée
│   ├── Dockerfile
│   ├── agent.py            # Orchestration des scanners locaux
│   ├── rules/              # Règles YARA
│   └── scanners/           # ClamAV, YARA, PE, Office, PDF, Static, Metadata
│
└── launch.sh               # Script de démarrage
```

---

## Prérequis

- Kali Linux / Debian / Ubuntu
- Docker + Docker Compose
- Python 3.11+ avec pip
- Firefox

---

## Installation

### 1. Cloner le dépôt

```bash
git clone https://github.com/VOTRE_USER/securedownload.git
cd securedownload
```

### 2. Créer l'environnement Python

```bash
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn docker pydantic python-multipart
```

### 3. Télécharger les règles YARA communautaires (optionnel mais recommandé)

```bash
cd sandbox/rules
git clone --depth=1 https://github.com/Neo23x0/signature-base tmp_sig
cp tmp_sig/yara/*.yar . 2>/dev/null || true
rm -rf tmp_sig
```

### 4. Builder l'image Docker

```bash
cd sandbox
docker build -t secure-sandbox:latest .
# (3-5 min — télécharge la base ClamAV)
```

### 5. Lancer l'orchestrateur

```bash
cd ..
./launch.sh
```

### 6. Installer l'extension Firefox

1. Ouvrir `about:debugging` dans Firefox
2. Cliquer **Load Temporary Add-on**
3. Sélectionner `extension/manifest.json`

---

## Configuration des clés API

Cliquer sur l'icône 🔍 dans Firefox → Dashboard → section **Clés API**

| Service | Gratuit | Lien |
|---------|---------|------|
| VirusTotal | 500 req/jour | [virustotal.com](https://www.virustotal.com) |
| HybridAnalysis | 200 req/jour | [hybrid-analysis.com](https://www.hybrid-analysis.com) |
| MalwareBazaar | Sans clé | Automatique |

---

## Scanners intégrés

| Scanner | Description |
|---------|-------------|
| **ClamAV** | Antivirus open-source avec base virale à jour |
| **YARA** | 700+ règles APT/malware (signature-base) |
| **Analyse statique** | Entropie, strings suspects, sections packer |
| **PE Analyzer** | Imports suspects, packing UPX/Themida |
| **Office Analyzer** | Macros VBA, auto-exec, DDE |
| **PDF Analyzer** | JavaScript, OpenAction, fichiers embarqués |
| **Metadata** | ExifTool — auteur, logiciel, dates |
| **Behavioral** | strace sur ELF — syscalls réseau/fichiers |
| **VirusTotal** | 70+ moteurs antivirus |
| **MalwareBazaar** | Base de hachages malveillants |
| **HybridAnalysis** | Analyse comportementale cloud |

---

## Sécurité du sandbox

- Conteneur Docker **read-only** avec tmpfs
- **Réseau coupé** avant l'analyse locale
- `cap_drop: ALL` + `no-new-privileges`
- Limite mémoire 1GB, CPU 50%
- Timeout automatique 5 minutes
- Nettoyage des conteneurs orphelins au démarrage

---

## License

sebbrg360