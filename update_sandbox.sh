#!/bin/bash
# Met à jour les règles YARA et la base ClamAV dans le conteneur sandbox
# Lancé automatiquement par launch.sh au démarrage

BASE="$(cd "$(dirname "$0")" && pwd)"
RULES_DIR="$BASE/sandbox/rules"
IMAGE="secure-sandbox:latest"

echo "[update] Mise à jour des règles YARA et ClamAV..."

# ── YARA : mise à jour signature-base ────────────────────────────────────────
if [ -d "$RULES_DIR/signature-base" ]; then
  echo "[update] YARA : git pull signature-base..."
  cd "$RULES_DIR/signature-base"
  git pull --quiet 2>/dev/null && echo "[update] YARA : à jour" || echo "[update] YARA : git pull échoué (offline?)"
  cd "$BASE"
  # Copier les nouvelles règles
  cp "$RULES_DIR/signature-base/yara/"*.yar "$RULES_DIR/" 2>/dev/null
  echo "[update] YARA : règles copiées"
else
  echo "[update] YARA : téléchargement signature-base (première fois)..."
  mkdir -p "$RULES_DIR"
  cd "$RULES_DIR"
  git clone --depth=1 --quiet https://github.com/Neo23x0/signature-base signature-base 2>/dev/null
  if [ $? -eq 0 ]; then
    cp signature-base/yara/*.yar . 2>/dev/null
    echo "[update] YARA : $(ls *.yar 2>/dev/null | wc -l) règles téléchargées"
  else
    echo "[update] YARA : clone échoué (offline?)"
  fi
  cd "$BASE"
fi

# ── ClamAV : freshclam dans le conteneur ─────────────────────────────────────
echo "[update] ClamAV : mise à jour base virale..."
docker run --rm \
  --network bridge \
  "$IMAGE" \
  sh -c "freshclam --quiet 2>/dev/null && echo 'ClamAV: base a jour' || echo 'ClamAV: mise a jour echouee (offline?)'" \
  2>/dev/null

echo "[update] Terminé."