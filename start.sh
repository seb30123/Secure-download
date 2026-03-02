#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== SecureDownload — Démarrage ==="

if ! docker info &>/dev/null; then
  echo "[ERREUR] Docker n'est pas démarré : sudo systemctl start docker"
  exit 1
fi

# Build image sandbox
if ! docker image inspect secure-sandbox:latest &>/dev/null; then
  echo "[1/3] Build de l'image Docker sandbox..."
  docker build -t secure-sandbox:latest "$SCRIPT_DIR/sandbox/"
else
  echo "[1/3] Image Docker déjà présente."
fi

# Venv
echo "[2/3] Activation de l'environnement Python..."
source "$SCRIPT_DIR/venv/bin/activate"

# Orchestrateur
echo "[3/3] Démarrage de l'orchestrateur sur http://127.0.0.1:8765"
cd "$SCRIPT_DIR/orchestrator"
python main.py
