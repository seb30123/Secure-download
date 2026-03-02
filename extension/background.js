"use strict";

const ORCHESTRATOR = "http://127.0.0.1:8765";

const capturedRequests = {};
const processingUrls   = new Set();
const pendingNotifs    = new Map(); // download_id → interval pour notif finale

let activeScans = 0;
function updateBadge() {
  browser.browserAction.setBadgeText({ text: activeScans > 0 ? String(activeScans) : "" });
  browser.browserAction.setBadgeBackgroundColor({ color: "#f0a500" });
}

let domainWhitelist = [];
async function loadWhitelist() {
  try {
    const cfg = await fetch(`${ORCHESTRATOR}/config`).then(r => r.json());
    domainWhitelist = cfg.domain_whitelist || [];
  } catch (e) {}
}
loadWhitelist();

function isDomainWhitelisted(url) {
  try {
    const h = new URL(url).hostname;
    return domainWhitelist.some(d => h === d || h.endsWith("." + d));
  } catch (e) { return false; }
}

function uuidv4() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === "x" ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

// ── Notification finale (poll en arrière-plan) ────────────────────────────────
function startFinalNotifPoller(downloadId, filename) {
  if (pendingNotifs.has(downloadId)) return;

  const interval = setInterval(async () => {
    try {
      const res  = await fetch(`${ORCHESTRATOR}/report/${downloadId}`);
      if (!res.ok) return;
      const data = await res.json();
      if (!data.ready) return;

      clearInterval(interval);
      pendingNotifs.delete(downloadId);

      const verdict = data.report?.verdict || "UNKNOWN";
      const score   = data.report?.score ?? 0;
      const icons   = { CLEAN: "✅", SUSPICIOUS: "⚠️", MALICIOUS: "🚨" };
      const msgs    = {
        CLEAN:      `Fichier sûr (score ${score}/100)`,
        SUSPICIOUS: `Fichier suspect — vérifiez (score ${score}/100)`,
        MALICIOUS:  `⚠️ FICHIER DANGEREUX — score ${score}/100`,
      };

      browser.notifications.create(`final_${downloadId}`, {
        type:    "basic",
        iconUrl: "icons/icon48.png",
        title:   `SecureDownload — ${icons[verdict] || "❓"} ${verdict}`,
        message: `${decodeURIComponent(filename)}\n${msgs[verdict] || "Analyse terminée"}`,
      });
    } catch (e) {}
  }, 2000);

  pendingNotifs.set(downloadId, interval);

  // Arrêt automatique après 10 minutes
  setTimeout(() => {
    if (pendingNotifs.has(downloadId)) {
      clearInterval(pendingNotifs.get(downloadId));
      pendingNotifs.delete(downloadId);
    }
  }, 600000);
}

// ── Détection HTML (session expirée) ─────────────────────────────────────────
function looksLikeHTML(buffer) {
  const head = new Uint8Array(buffer.slice(0, 512));
  const text = new TextDecoder("utf-8", { fatal: false }).decode(head).trimStart().toLowerCase();
  return text.startsWith("<!doctype") || text.startsWith("<html") ||
         text.startsWith("<?xml") || text.includes("<head>") ||
         text.includes("<body") || text.includes("not authorized") ||
         text.includes("unauthorized") || text.includes("access denied");
}

// ── Capture POST body ─────────────────────────────────────────────────────────
browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.method !== "POST") return;
    capturedRequests[details.requestId] = {
      url:      details.url,
      formData: details.requestBody?.formData || null,
      rawBody:  details.requestBody?.raw      || null,
      ts:       Date.now(),
    };
  },
  { urls: ["<all_urls>"] },
  ["requestBody"]
);

browser.webRequest.onCompleted.addListener(
  (d) => { setTimeout(() => delete capturedRequests[d.requestId], 5000); },
  { urls: ["<all_urls>"] }
);
browser.webRequest.onErrorOccurred.addListener(
  (d) => { delete capturedRequests[d.requestId]; },
  { urls: ["<all_urls>"] }
);

setInterval(() => {
  const now = Date.now();
  for (const id of Object.keys(capturedRequests))
    if (now - capturedRequests[id].ts > 30000) delete capturedRequests[id];
}, 10000);


// ── Intercepter les téléchargements ───────────────────────────────────────────
browser.downloads.onCreated.addListener(async (item) => {
  if (!item.url || item.url.startsWith("data:")) return;
  if (item.url.startsWith("blob:moz-extension://")) return;

  // Blob URL d'un autre site (ex: github.com) — impossible à fetcher cross-origin
  if (item.url.startsWith("blob:") && !item.url.startsWith("blob:moz-extension://")) {
    console.log(`[SecureDownload] Blob URL externe ignorée (non interceptable): ${item.url}`);
    return;
  }

  const normUrl = normalizeUrl(item.url);
  if (processingUrls.has(normUrl)) {
    try { await browser.downloads.cancel(item.id); await browser.downloads.erase({ id: item.id }); } catch (e) {}
    return;
  }
  if (isDomainWhitelisted(item.url)) return;

  try { await browser.downloads.cancel(item.id); await browser.downloads.erase({ id: item.id }); } catch (e) {}

  const filename = extractFilename(item);
  console.log(`[SecureDownload] Intercepté: ${filename}`);

  processingUrls.add(normUrl);
  activeScans++;
  updateBadge();

  const downloadId = uuidv4();

  browser.notifications.create(`notif_${Date.now()}`, {
    type: "basic", iconUrl: "icons/icon48.png",
    title: "🔍 SecureDownload",
    message: `${filename} — Analyse en cours…`,
  });

  // Ouvrir la popup immédiatement
  browser.windows.create({
    url:    browser.runtime.getURL(`popup/scan.html?id=${downloadId}&filename=${encodeURIComponent(filename)}`),
    type:   "popup",
    width:  560,
    height: 750,
  });

  // Lancer le poller de notification finale en arrière-plan
  startFinalNotifPoller(downloadId, filename);

  try {
    let bytes;

    if (item.url.startsWith("blob:")) {
      const blob = await fetch(item.url).then(r => r.blob());
      bytes = await blob.arrayBuffer();
    } else {
      let captured = null;
      for (let i = 0; i < 20; i++) {
        captured = Object.values(capturedRequests).find(
          r => normalizeUrl(r.url) === normUrl && (r.formData || r.rawBody)
        );
        if (captured) break;
        await sleep(50);
      }

      let fetchOptions = { credentials: "include" };

      if (captured?.formData) {
        const body = new FormData();
        for (const [k, vals] of Object.entries(captured.formData))
          for (const v of vals) body.append(k, v);
        fetchOptions.method = "POST";
        fetchOptions.body   = body;
        console.log(`[SecureDownload] Replay POST formData`);
      } else if (captured?.rawBody?.length > 0) {
        const parts  = captured.rawBody.map(p => p.bytes || new ArrayBuffer(0));
        const total  = parts.reduce((a, b) => a + b.byteLength, 0);
        const merged = new Uint8Array(total);
        let off = 0;
        for (const p of parts) { merged.set(new Uint8Array(p), off); off += p.byteLength; }
        fetchOptions.method = "POST";
        fetchOptions.body   = merged;
        console.log(`[SecureDownload] Replay POST rawBody`);
      } else {
        fetchOptions.method = "GET";
        console.warn(`[SecureDownload] Fallback GET`);
      }

      let res = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          res = await fetch(item.url, fetchOptions);
          if (res.ok) break;
          if (attempt < 3) await sleep(500 * attempt);
        } catch (e) {
          if (attempt === 3) throw e;
          await sleep(500 * attempt);
        }
      }
      if (!res?.ok) throw new Error(`HTTP ${res?.status}`);

      bytes = await res.arrayBuffer();

      const ct = res.headers.get("content-type") || "";
      if (ct.includes("text/html") || looksLikeHTML(bytes)) {
        const text = new TextDecoder().decode(bytes.slice(0, 2000));
        const m = text.match(/message_error[^>]*>([^<]{5,80})/i) ||
                  text.match(/<title>([^<]{5,60})<\/title>/i);
        throw new Error(`Session expirée${m ? ` (${m[1].trim()})` : ""} — reconnectez-vous`);
      }

      console.log(`[SecureDownload] Reçu ${bytes.byteLength} bytes`);
    }

    // ── Upload : base64 pour petits fichiers, binaire pour gros ──────────────
    const CHUNK_THRESHOLD = 5 * 1024 * 1024; // 5 MB

    if (bytes.byteLength <= CHUNK_THRESHOLD) {
      // Petit fichier : base64 classique
      await uploadBase64(bytes, filename, item.url, downloadId);
    } else {
      // Gros fichier : upload binaire par chunks
      await uploadChunked(bytes, filename, item.url, downloadId);
    }

    console.log(`[SecureDownload] Upload OK → ${downloadId}`);

  } catch (e) {
    console.error("[SecureDownload] Erreur:", e);
    clearInterval(pendingNotifs.get(downloadId));
    pendingNotifs.delete(downloadId);
    browser.notifications.create(`err_${Date.now()}`, {
      type: "basic", iconUrl: "icons/icon48.png",
      title: "SecureDownload — Erreur",
      message: String(e.message).substring(0, 200),
    });
  } finally {
    processingUrls.delete(normUrl);
    activeScans = Math.max(0, activeScans - 1);
    updateBadge();
  }
});


// ── Upload base64 (fichiers ≤ 5 MB) ──────────────────────────────────────────
async function uploadBase64(bytes, filename, url, downloadId) {
  const base64 = arrayBufferToBase64(bytes);
  let res = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      res = await fetch(`${ORCHESTRATOR}/upload`, {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ filename, data: base64, url, download_id: downloadId }),
      });
      if (res.ok) return;
      if (attempt < 3) await sleep(1000 * attempt);
    } catch (e) {
      if (attempt === 3) throw new Error(`Orchestrateur inaccessible: ${e.message}`);
      await sleep(1000 * attempt);
    }
  }
  throw new Error(`Orchestrateur HTTP ${res?.status}`);
}


// ── Upload binaire par chunks (fichiers > 5 MB) ───────────────────────────────
async function uploadChunked(bytes, filename, url, downloadId) {
  const CHUNK_SIZE  = 2 * 1024 * 1024; // 2 MB par chunk
  const totalChunks = Math.ceil(bytes.byteLength / CHUNK_SIZE);
  const data        = new Uint8Array(bytes);

  console.log(`[SecureDownload] Upload chunked: ${bytes.byteLength} bytes → ${totalChunks} chunks`);

  for (let i = 0; i < totalChunks; i++) {
    const start  = i * CHUNK_SIZE;
    const end    = Math.min(start + CHUNK_SIZE, bytes.byteLength);
    const chunk  = data.slice(start, end);
    const isLast = i === totalChunks - 1;

    const form = new FormData();
    form.append("file",         new Blob([chunk]), filename);
    form.append("download_id",  downloadId);
    form.append("filename",     filename);
    form.append("url",          url);
    form.append("chunk_index",  String(i));
    form.append("total_chunks", String(totalChunks));
    form.append("is_last",      String(isLast));

    let res = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        res = await fetch(`${ORCHESTRATOR}/upload/chunk`, { method: "POST", body: form });
        if (res.ok) break;
        if (attempt < 3) await sleep(500 * attempt);
      } catch (e) {
        if (attempt === 3) throw new Error(`Chunk ${i} échoué: ${e.message}`);
        await sleep(500 * attempt);
      }
    }
    if (!res?.ok) throw new Error(`Chunk ${i}: HTTP ${res?.status}`);
    console.log(`[SecureDownload] Chunk ${i+1}/${totalChunks} OK`);
  }
}


// ── Helpers ───────────────────────────────────────────────────────────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const CHUNK = 8192;
  for (let i = 0; i < bytes.byteLength; i += CHUNK)
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  return btoa(binary);
}

function normalizeUrl(url) {
  try { return new URL(url).href.split("?")[0]; } catch (e) { return url; }
}

function extractFilename(item) {
  if (item.filename) {
    const parts = item.filename.replace(/\\/g, "/").split("/");
    if (parts[parts.length - 1]) return parts[parts.length - 1];
  }
  try {
    const name = new URL(item.url).pathname.split("/").pop().split("?")[0];
    if (name?.includes(".")) return name;
  } catch (e) {}
  return "fichier_inconnu";
}