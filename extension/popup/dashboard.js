"use strict";

const ORCH = "http://127.0.0.1:8765";

async function init() {
  // Status orchestrateur
  try {
    const h = await fetch(`${ORCH}/health`);
    if (h.ok) {
      document.getElementById("statusDot").className = "dot";
      document.getElementById("statusText").textContent = "En ligne";
    } else throw new Error();
  } catch {
    document.getElementById("statusDot").className = "dot off";
    document.getElementById("statusText").textContent = "Hors ligne";
  }

  // Stats
  try {
    const s = await fetch(`${ORCH}/stats`).then(r => r.json());
    document.getElementById("statTotal").textContent = s.total;
    document.getElementById("statClean").textContent = s.clean;
    document.getElementById("statSusp").textContent  = s.suspicious;
    document.getElementById("statMal").textContent   = s.malicious;
  } catch {
    ["statTotal","statClean","statSusp","statMal"].forEach(id => {
      document.getElementById(id).textContent = "—";
    });
  }

  // Config actuelle
  try {
    const cfg = await fetch(`${ORCH}/config`).then(r => r.json());
    if (cfg.vt_api_key_set) document.getElementById("vtKey").placeholder = "••••••••••• (configurée)";
    if (cfg.ha_api_key_set) document.getElementById("haKey").placeholder = "••••••••••• (configurée)";
    if (cfg.domain_whitelist?.length)
      document.getElementById("whitelist").value = cfg.domain_whitelist.join(", ");
  } catch {}

  // Scans actifs
  try {
    const inst = await fetch(`${ORCH}/instances`).then(r => r.json());
    const active = (inst.instances || []).filter(i =>
      !["done","error"].includes(i.status)
    ).length;
    if (active > 0) {
      document.getElementById("activeScans").style.display = "block";
      document.getElementById("activeScanCount").textContent = active;
    }
  } catch {}
}

// Sauvegarder config
document.getElementById("btnSave").addEventListener("click", async () => {
  const vt  = document.getElementById("vtKey").value.trim();
  const ha  = document.getElementById("haKey").value.trim();
  const wl  = document.getElementById("whitelist").value.trim();
  try {
    const r = await fetch(`${ORCH}/config`, {
      method:  "POST",
      headers: {"Content-Type": "application/json"},
      body:    JSON.stringify({ vt_api_key: vt, ha_api_key: ha, domain_whitelist: wl }),
    });
    if (r.ok) {
      const msg = document.getElementById("savedMsg");
      msg.style.display = "block";
      setTimeout(() => { msg.style.display = "none"; }, 2500);
      document.getElementById("vtKey").value = "";
      document.getElementById("haKey").value = "";
    }
  } catch (e) {
    alert("Erreur : orchestrateur inaccessible");
  }
});

// Historique
document.getElementById("btnHistory").addEventListener("click", () => {
  browser.windows.create({
    url:    browser.runtime.getURL("popup/history.html"),
    type:   "popup",
    width:  620,
    height: 700,
  });
});

// Tout effacer
document.getElementById("btnClear").addEventListener("click", async () => {
  if (!confirm("Effacer tout l'historique ?")) return;
  try {
    await fetch(`${ORCH}/history`, { method: "DELETE" });
    ["statTotal","statClean","statSusp","statMal"].forEach(id => {
      document.getElementById(id).textContent = "0";
    });
  } catch (e) {
    alert("Erreur : " + e.message);
  }
});

init();