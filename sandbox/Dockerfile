FROM python:3.11-slim

# ── Outils système ────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    clamav \
    clamav-freshclam \
    libmagic1 \
    libimage-exiftool-perl \
    strace \
    file \
    binutils \
    wget \
    unzip \
    p7zip-full \
    unrar-free \
    && rm -rf /var/lib/apt/lists/*

# ── Mise à jour base virale ClamAV ────────────────────────────────────────────
RUN mkdir -p /var/lib/clamav && \
    freshclam --quiet 2>/dev/null || \
    wget -q -O /var/lib/clamav/main.cvd https://database.clamav.net/main.cvd || \
    echo "ClamAV DB update skipped"

# ── Dépendances Python ────────────────────────────────────────────────────────
RUN pip install --no-cache-dir \
    yara-python \
    pefile \
    python-magic \
    oletools \
    requests

WORKDIR /sandbox

# ── Copier le code ────────────────────────────────────────────────────────────
COPY . /sandbox/

RUN mkdir -p /sandbox/workdir /sandbox/rules && \
    chmod -R 755 /sandbox

CMD ["sleep", "7200"]