#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== SecureDownload — Lancement ==="
# Tuer les anciens processus
fuser -k -n tcp 8765 2>/dev/null || true
pkill -f "python main.py" 2>/dev/null || true
sleep 1

# 1. Vérifier Docker
if ! docker info &>/dev/null; then
  echo "[!] Docker non démarré — tentative de démarrage..."
  sudo systemctl start docker
  sleep 2
fi

# 2. Build image si nécessaire
if ! docker image inspect secure-sandbox:latest &>/dev/null; then
  echo "[1/2] Build image sandbox..."
  docker build -t secure-sandbox:latest "$SCRIPT_DIR/sandbox/"
else
  echo "[1/2] Image sandbox OK."
fi

# 3. Lancer l'orchestrateur
echo "[2/2] Démarrage orchestrateur sur localhost:8765..."
source "$SCRIPT_DIR/venv/bin/activate"
cd "$SCRIPT_DIR/orchestrator"

python main.py &
ORCH_PID=$!

# Attendre que l'orchestrateur soit prêt
for i in {1..20}; do
  if curl -s http://127.0.0.1:8765/health > /dev/null 2>&1; then
    echo "Orchestrateur prêt !"
    break
  fi
  sleep 1
done

echo ""
echo "============================================"
echo " SecureDownload est opérationnel !"
echo " Orchestrateur : http://localhost:8765"
echo ""
echo " Pour activer l'extension Firefox :"
echo " 1. Ouvrir about:debugging dans Firefox"
echo " 2. Cliquer 'Load Temporary Add-on'"
echo " 3. Sélectionner :"
echo "    $SCRIPT_DIR/extension/manifest.json"
echo "============================================"

trap "echo 'Arrêt...'; kill $ORCH_PID 2>/dev/null; docker stop \$(docker ps -q --filter name=sandbox_) 2>/dev/null" INT TERM
wait $ORCH_PID