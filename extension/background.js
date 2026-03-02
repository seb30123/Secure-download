"use strict";

const ORCHESTRATOR = "http://127.0.0.1:8765";

const capturedRequests = {};   // POST body capture
const recentCdnUrls    = [];   // GET CDN URLs (pour matcher les blobs GitHub)
const processingUrls   = new Set();
const pendingNotifs    = new Map();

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

// ── Notification finale ───────────────────────────────────────────────────────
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
      const verdict = data.report && data.report.verdict ? data.report.verdict : "UNKNOWN";
      const score   = data.report && data.report.score != null ? data.report.score : 0;
      const icons   = { CLEAN: "OK", SUSPICIOUS: "SUSPECT", MALICIOUS: "DANGEREUX" };
      browser.notifications.create("final_" + downloadId, {
        type: "basic", iconUrl: "icons/icon48.png",
        title: "SecureDownload — " + (icons[verdict] || verdict),
        message: decodeURIComponent(filename) + " — Score: " + score + "/100",
      });
    } catch (e) {}
  }, 2000);
  pendingNotifs.set(downloadId, interval);
  setTimeout(() => {
    if (pendingNotifs.has(downloadId)) {
      clearInterval(pendingNotifs.get(downloadId));
      pendingNotifs.delete(downloadId);
    }
  }, 600000);
}

// ── Détection HTML ────────────────────────────────────────────────────────────
function looksLikeHTML(buffer) {
  const head = new Uint8Array(buffer.slice(0, 512));
  const text = new TextDecoder("utf-8", { fatal: false }).decode(head).trimStart().toLowerCase();
  return text.startsWith("<!doctype") || text.startsWith("<html") ||
         text.startsWith("<?xml")     || text.includes("<head>") ||
         text.includes("<body")       || text.includes("not authorized") ||
         text.includes("unauthorized")|| text.includes("access denied");
}

// ── URLs CDN qui correspondent à des fichiers GitHub ─────────────────────────
function isGitHubCdnUrl(url) {
  try {
    const h = new URL(url).hostname;
    return h === "objects.githubusercontent.com"   ||
           h === "codeload.github.com"             ||
           h === "github-releases.githubusercontent.com" ||
           h.endsWith(".githubusercontent.com");
  } catch (e) { return false; }
}

// ── Capture des requêtes réseau ───────────────────────────────────────────────
browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    // Capturer les POST pour replay
    if (details.method === "POST") {
      capturedRequests[details.requestId] = {
        url:      details.url,
        formData: details.requestBody && details.requestBody.formData ? details.requestBody.formData : null,
        rawBody:  details.requestBody && details.requestBody.raw      ? details.requestBody.raw      : null,
        ts:       Date.now(),
      };
    }
    // Capturer les GET vers les CDN GitHub (pour associer aux blobs)
    if (details.method === "GET" && isGitHubCdnUrl(details.url)) {
      recentCdnUrls.push({ url: details.url, tabId: details.tabId, ts: Date.now() });
      // Garder seulement les 20 dernières entrées
      if (recentCdnUrls.length > 20) recentCdnUrls.shift();
    }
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
  // Nettoyer les CDN URLs de plus de 10 secondes
  while (recentCdnUrls.length > 0 && now - recentCdnUrls[0].ts > 10000)
    recentCdnUrls.shift();
}, 10000);


// ── Traitement d'un téléchargement ───────────────────────────────────────────
async function processDownload(item) {
  if (!item.url || item.url.startsWith("data:")) return;
  if (item.url.startsWith("blob:moz-extension://")) return;

  // Ignorer les téléchargements internes (export rapport, fichier scanné)
  if (item.url.startsWith("http://127.0.0.1:8765/") ||
      item.url.startsWith("http://localhost:8765/") ||
      item.url.startsWith("blob:null/")) return;

  // Blob URL externe (ex: GitHub)
  if (item.url.startsWith("blob:")) {
    const isFromGitHub = item.url.startsWith("blob:https://github.com") ||
                         (item.referrer && item.referrer.includes("github.com"));

    let realUrl = null;

    // Stratégie 1 : chercher une URL CDN GitHub récente (< 3 secondes)
    if (isFromGitHub) {
      const now = Date.now();
      for (let i = recentCdnUrls.length - 1; i >= 0; i--) {
        if (now - recentCdnUrls[i].ts < 3000) {
          realUrl = recentCdnUrls[i].url;
          console.log("[SecureDownload] Blob GitHub → CDN URL trouvée: " + realUrl);
          break;
        }
      }
    }

    // Stratégie 2 : utiliser finalUrl si disponible et valide
    if (!realUrl && item.finalUrl && item.finalUrl.startsWith("http") && item.finalUrl !== item.url) {
      realUrl = item.finalUrl;
      console.log("[SecureDownload] Blob → finalUrl: " + realUrl);
    }

    if (realUrl) {
      try { await browser.downloads.cancel(item.id); await browser.downloads.erase({ id: item.id }); } catch(e) {}
      // Attendre que le CDN ait bien reçu la requête avant de re-fetcher
      await sleep(300);
      await processDownload(Object.assign({}, item, { url: realUrl, _fromBlob: true }));
    } else {
      console.log("[SecureDownload] Blob URL sans URL réelle — ignorée");
    }
    return;
  }

  const normUrl = normalizeUrl(item.url);
  if (processingUrls.has(normUrl)) {
    try { await browser.downloads.cancel(item.id); await browser.downloads.erase({ id: item.id }); } catch (e) {}
    return;
  }
  if (isDomainWhitelisted(item.url)) return;

  // Ne pas annuler si on vient d'un blob (pas de vrai download en cours)
  if (!item._fromBlob) {
    try { await browser.downloads.cancel(item.id); await browser.downloads.erase({ id: item.id }); } catch (e) {}
  }

  const filename = extractFilename(item);
  console.log("[SecureDownload] Intercepté: " + filename);

  processingUrls.add(normUrl);
  activeScans++;
  updateBadge();

  const downloadId = uuidv4();

  browser.notifications.create("notif_" + Date.now(), {
    type: "basic", iconUrl: "icons/icon48.png",
    title: "SecureDownload — Analyse en cours",
    message: filename + "...",
  });

  browser.windows.create({
    url:    browser.runtime.getURL("popup/scan.html?id=" + downloadId + "&filename=" + encodeURIComponent(filename)),
    type:   "popup",
    width:  560,
    height: 750,
  });

  startFinalNotifPoller(downloadId, filename);

  try {
    let bytes;
    let captured = null;

    // Chercher un POST capturé pour cette URL
    for (let i = 0; i < 20; i++) {
      captured = Object.values(capturedRequests).find(
        r => normalizeUrl(r.url) === normUrl && (r.formData || r.rawBody)
      );
      if (captured) break;
      await sleep(50);
    }

    let fetchOptions = { credentials: "include" };

    if (captured && captured.formData) {
      const body = new FormData();
      for (const k of Object.keys(captured.formData))
        for (const v of captured.formData[k]) body.append(k, v);
      fetchOptions.method = "POST";
      fetchOptions.body   = body;
      console.log("[SecureDownload] Replay POST formData");
    } else if (captured && captured.rawBody && captured.rawBody.length > 0) {
      const parts  = captured.rawBody.map(p => p.bytes || new ArrayBuffer(0));
      const total  = parts.reduce((a, b) => a + b.byteLength, 0);
      const merged = new Uint8Array(total);
      let off = 0;
      for (const p of parts) { merged.set(new Uint8Array(p), off); off += p.byteLength; }
      fetchOptions.method = "POST";
      fetchOptions.body   = merged;
      console.log("[SecureDownload] Replay POST rawBody");
    } else {
      fetchOptions.method = "GET";
      console.log("[SecureDownload] Fallback GET");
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
    if (!res || !res.ok) throw new Error("HTTP " + (res ? res.status : "?"));

    bytes = await res.arrayBuffer();

    const ct = res.headers.get("content-type") || "";
    if (ct.includes("text/html") || looksLikeHTML(bytes)) {
      const text = new TextDecoder().decode(bytes.slice(0, 2000));
      const m = text.match(/message_error[^>]*>([^<]{5,80})/i) ||
                text.match(/<title>([^<]{5,60})<\/title>/i);
      throw new Error("Session expirée" + (m ? " (" + m[1].trim() + ")" : "") + " — reconnectez-vous");
    }

    console.log("[SecureDownload] Recu " + bytes.byteLength + " bytes");

    const CHUNK_THRESHOLD = 5 * 1024 * 1024;
    if (bytes.byteLength <= CHUNK_THRESHOLD) {
      await uploadBase64(bytes, filename, item.url, downloadId);
    } else {
      await uploadChunked(bytes, filename, item.url, downloadId);
    }

    console.log("[SecureDownload] Upload OK → " + downloadId);

  } catch (e) {
    console.error("[SecureDownload] Erreur:", e);
    if (pendingNotifs.has(downloadId)) {
      clearInterval(pendingNotifs.get(downloadId));
      pendingNotifs.delete(downloadId);
    }
    browser.notifications.create("err_" + Date.now(), {
      type: "basic", iconUrl: "icons/icon48.png",
      title: "SecureDownload — Erreur",
      message: String(e.message).substring(0, 200),
    });
  } finally {
    processingUrls.delete(normUrl);
    activeScans = Math.max(0, activeScans - 1);
    updateBadge();
  }
}

browser.downloads.onCreated.addListener(processDownload);


// ── Upload base64 (fichiers <= 5 MB) ─────────────────────────────────────────
async function uploadBase64(bytes, filename, url, downloadId) {
  const base64 = arrayBufferToBase64(bytes);
  let res = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      res = await fetch(ORCHESTRATOR + "/upload", {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ filename: filename, data: base64, url: url, download_id: downloadId }),
      });
      if (res.ok) return;
      if (attempt < 3) await sleep(1000 * attempt);
    } catch (e) {
      if (attempt === 3) throw new Error("Orchestrateur inaccessible: " + e.message);
      await sleep(1000 * attempt);
    }
  }
  throw new Error("Orchestrateur HTTP " + (res ? res.status : "?"));
}


// ── Upload binaire par chunks (fichiers > 5 MB) ───────────────────────────────
async function uploadChunked(bytes, filename, url, downloadId) {
  const CHUNK_SIZE  = 2 * 1024 * 1024;
  const totalChunks = Math.ceil(bytes.byteLength / CHUNK_SIZE);
  const data        = new Uint8Array(bytes);

  console.log("[SecureDownload] Upload chunked: " + bytes.byteLength + " bytes → " + totalChunks + " chunks");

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
        res = await fetch(ORCHESTRATOR + "/upload/chunk", { method: "POST", body: form });
        if (res.ok) break;
        if (attempt < 3) await sleep(500 * attempt);
      } catch (e) {
        if (attempt === 3) throw new Error("Chunk " + i + " echoue: " + e.message);
        await sleep(500 * attempt);
      }
    }
    if (!res || !res.ok) throw new Error("Chunk " + i + ": HTTP " + (res ? res.status : "?"));
    console.log("[SecureDownload] Chunk " + (i+1) + "/" + totalChunks + " OK");
  }
}


// ── Helpers ───────────────────────────────────────────────────────────────────
const sleep = ms => new Promise(r => setTimeout(r, ms));

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const CHUNK = 8192;
  for (let i = 0; i < bytes.byteLength; i += CHUNK)
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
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
    if (name && name.includes(".")) return name;
  } catch (e) {}
  return "fichier_inconnu";
}