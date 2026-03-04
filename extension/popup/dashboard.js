"use strict";

const ORCHESTRATOR = "http://localhost:8765";

async function init() {
  // Status orchestrateur
  try {
    const res  = await fetch(`${ORCHESTRATOR}/health`, { signal: AbortSignal.timeout(2000) });
    const data = await res.json();
    document.getElementById("orchStatus").textContent = "En ligne ✓";
    document.getElementById("orchStatus").style.color = "#3fb950";
    document.getElementById("statusDot").classList.remove("off");
  } catch (e) {
    document.getElementById("orchStatus").textContent = "Hors ligne ✗";
    document.getElementById("orchStatus").style.color = "#f85149";
    document.getElementById("statusDot").classList.add("off");
  }

  // Stats
  try {
    const res   = await fetch(`${ORCHESTRATOR}/stats`);
    const stats = await res.json();
    document.getElementById("totalScans").textContent = stats.total || 0;
    document.getElementById("threats").textContent    =
      `${stats.malicious || 0} malveillants · ${stats.suspicious || 0} suspects`;
  } catch (e) {}

  // Config actuelle
  try {
    const res = await fetch(`${ORCHESTRATOR}/config`);
    const cfg = await res.json();
    document.getElementById("vtKey").placeholder    = cfg.vt_api_key_set  ? "••••••••" : "Votre clé API VT…";
    document.getElementById("haKey").placeholder    = cfg.ha_api_key_set  ? "••••••••" : "Votre clé API HA…";
    if (document.getElementById("mbKey"))
      document.getElementById("mbKey").placeholder  = cfg.mb_api_key_set  ? "••••••••" : "Votre clé API MB…";
     if (document.getElementById("gsbKey"))
      document.getElementById("gsbKey").placeholder = cfg.gsb_api_key_set ? "••••••••" : "Votre clé API GSB…";
    document.getElementById("whitelist").value      = (cfg.domain_whitelist || []).join(", ");
  } catch (e) {}
}

// Historique
document.getElementById("btnHistory").addEventListener("click", (e) => {
  e.preventDefault();
  browser.windows.create({
    url:    browser.runtime.getURL("popup/history.html"),
    type:   "popup",
    width:  580,
    height: 600,
  });
});

// Sauvegarder config
document.getElementById("btnSave").addEventListener("click", async () => {
  const vt  = document.getElementById("vtKey").value.trim();
  const ha  = document.getElementById("haKey").value.trim();
  const mb  = document.getElementById("mbKey")  ? document.getElementById("mbKey").value.trim()  : "";
  const gsb = document.getElementById("gsbKey") ? document.getElementById("gsbKey").value.trim() : "";
  const wl  = document.getElementById("whitelist").value
    .split(",").map(d => d.trim()).filter(Boolean).join(",");

  const body = {};
  if (vt) body.vt_api_key = vt;
  if (ha) body.ha_api_key = ha;
  if (mb)  body.mb_api_key  = mb;
  if (gsb) body.gsb_api_key = gsb;
  body.domain_whitelist = wl;

  try {
    const res = await fetch(`${ORCHESTRATOR}/config`, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    document.getElementById("saveMsg").style.display = "block";
    setTimeout(() => { document.getElementById("saveMsg").style.display = "none"; }, 2000);
    document.getElementById("vtKey").value = "";
    document.getElementById("haKey").value = "";
    if (document.getElementById("mbKey"))  document.getElementById("mbKey").value  = "";
    if (document.getElementById("gsbKey")) document.getElementById("gsbKey").value = "";
  } catch (e) {
    alert("Erreur : " + e.message);
  }
});

init();