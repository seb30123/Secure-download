"use strict";

const ORCH = "http://127.0.0.1:8765";
let allScans = [];

const ICONS = { CLEAN:"✅", SUSPICIOUS:"⚠️", MALICIOUS:"🚨", UNKNOWN:"❓" };
const SCORE_CLS = { CLEAN:"score-clean", SUSPICIOUS:"score-suspicious", MALICIOUS:"score-malicious", UNKNOWN:"" };

function fmt(bytes) {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes/1024).toFixed(1)} KB`;
  return `${(bytes/1048576).toFixed(2)} MB`;
}

function render(scans) {
  const list = document.getElementById("list");
  if (!scans.length) {
    list.innerHTML = '<div class="empty">Aucun scan dans l\'historique</div>';
    return;
  }
  list.innerHTML = scans.map(s => `
    <div class="scan-item" data-id="${s.download_id}">
      <div class="verdict-icon">${ICONS[s.verdict] || "❓"}</div>
      <div class="scan-info">
        <div class="scan-name" title="${escHtml(s.filename)}">${escHtml(s.filename)}</div>
        <div class="scan-meta">${s.scanned_at || ""} · ${fmt(s.size_bytes)} · ${escHtml(s.file_type || "—")}</div>
      </div>
      <div class="scan-score ${SCORE_CLS[s.verdict] || ""}">${s.score}/100</div>
      <button class="del-btn" data-id="${s.download_id}" title="Supprimer">✕</button>
    </div>
  `).join("");
}

function updateBadges(scans) {
  document.getElementById("badgeClean").textContent =
    `${scans.filter(s=>s.verdict==="CLEAN").length} propres`;
  document.getElementById("badgeSusp").textContent =
    `${scans.filter(s=>s.verdict==="SUSPICIOUS").length} suspects`;
  document.getElementById("badgeMal").textContent =
    `${scans.filter(s=>s.verdict==="MALICIOUS").length} malveillants`;
  document.getElementById("footer").textContent =
    `${scans.length} scan(s) au total`;
}

async function load() {
  try {
    const data = await fetch(`${ORCH}/history`).then(r => r.json());
    allScans = data.history || [];
    render(allScans);
    updateBadges(allScans);
  } catch {
    document.getElementById("list").innerHTML =
      '<div class="empty">⚠️ Orchestrateur inaccessible</div>';
  }
}

// Recherche
document.getElementById("searchInput").addEventListener("input", e => {
  const q = e.target.value.toLowerCase();
  const filtered = allScans.filter(s =>
    s.filename?.toLowerCase().includes(q) ||
    s.url?.toLowerCase().includes(q) ||
    s.verdict?.toLowerCase().includes(q)
  );
  render(filtered);
});

// Actualiser
document.getElementById("btnRefresh").addEventListener("click", load);

// Tout effacer
document.getElementById("btnClearAll").addEventListener("click", async () => {
  if (!confirm("Effacer tout l'historique ?")) return;
  try {
    await fetch(`${ORCH}/history`, { method: "DELETE" });
    allScans = [];
    render([]);
    updateBadges([]);
  } catch (e) {
    alert("Erreur : " + e.message);
  }
});

// Clic sur un item → ouvrir le rapport
document.getElementById("list").addEventListener("click", async e => {
  // Supprimer
  const delBtn = e.target.closest(".del-btn");
  if (delBtn) {
    e.stopPropagation();
    const id = delBtn.getAttribute("data-id");
    try {
      await fetch(`${ORCH}/history/${id}`, { method: "DELETE" });
      allScans = allScans.filter(s => s.download_id !== id);
      render(allScans);
      updateBadges(allScans);
    } catch (err) {
      alert("Erreur suppression : " + err.message);
    }
    return;
  }

  // Ouvrir rapport
  const item = e.target.closest(".scan-item");
  if (item) {
    const id  = item.getAttribute("data-id");
    const s   = allScans.find(x => x.download_id === id);
    const name = s?.filename || "fichier";
    browser.windows.create({
      url:    browser.runtime.getURL(`popup/scan.html?id=${id}&filename=${encodeURIComponent(name)}`),
      type:   "popup",
      width:  560,
      height: 750,
    });
  }
});

function escHtml(s) {
  return String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

load();