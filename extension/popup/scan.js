"use strict";

const ORCHESTRATOR = "http://localhost:8765";
const POLL_INTERVAL = 1500;
const MAX_404 = 20; // apres 20 x 404 consecutifs → erreur

const params     = new URLSearchParams(window.location.search);
const downloadId = params.get("id");
const filename   = params.get("filename") || "fichier";

document.getElementById("filenameText").textContent = decodeURIComponent(filename);

if (!downloadId) {
  showError("Parametre id manquant.");
} else {
  pollStatus();
}

let pollTimer   = null;
let notFoundCount = 0;

const statusMessages = {
  created:     "Creation du sandbox...",
  downloading: "Reception du fichier...",
  scanning:    "Analyse locale en cours...",
  cti_lookup:  "Interrogation des bases CTI...",
  done:        "Analyse terminee.",
  error:       "Erreur detectee.",
};

async function pollStatus() {
  try {
    const res = await fetch(`${ORCHESTRATOR}/report/${downloadId}`);

    // 404 persistant = upload jamais arrivé
    if (res.status === 404) {
      notFoundCount++;
      if (notFoundCount >= MAX_404) {
        showError(
          "L'upload n'a pas atteint l'orchestrateur.\n" +
          "Cause probable : session expirée sur le site, ou erreur réseau.\n" +
          "Reconnectez-vous sur le site puis réessayez."
        );
        return;
      }
      pollTimer = setTimeout(pollStatus, POLL_INTERVAL);
      return;
    }

    notFoundCount = 0; // reset si on obtient une vraie réponse
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (data.status === "error") {
      showError(data.error || "Erreur inconnue dans le sandbox.");
      return;
    }

    if (!data.ready) {
      document.getElementById("scanStatus").textContent =
        data.label || statusMessages[data.status] || `En cours (${data.status})...`;
      pollTimer = setTimeout(pollStatus, POLL_INTERVAL);
      return;
    }

    clearTimeout(pollTimer);
    renderReport(data.report);
  } catch (e) {
    pollTimer = setTimeout(pollStatus, POLL_INTERVAL);
  }
}

function renderReport(report) {
  document.getElementById("scanningView").style.display = "none";
  document.getElementById("resultView").style.display   = "block";

  const verdict  = report.verdict || "UNKNOWN";
  const score    = report.score ?? 0;
  const fileType = report.file_type || report.file_type_desc || "---";

  const banner = document.getElementById("verdictBanner");
  banner.className = `verdict-banner ${verdict}`;
  document.getElementById("verdictIcon").textContent =
    verdict === "CLEAN" ? "v" : verdict === "MALICIOUS" ? "!" : verdict === "SUSPICIOUS" ? "?" : "?";
  document.getElementById("verdictLabel").textContent = verdict;
  document.getElementById("verdictScore").textContent =
    `Score: ${score}/100 - ${report.size_bytes ? formatBytes(report.size_bytes) : ""} - ${fileType}`;

  const grid     = document.getElementById("scannersGrid");
  grid.innerHTML = "";
  const scanners = report.scanners || {};

  function sc(name, fn) {
    const r = fn();
    const card = document.createElement("div");
    card.className = "scanner-card";
    card.innerHTML = `<div class="sc-name">${name}</div><div class="sc-result ${r.cls}">${r.text}</div>`;
    grid.appendChild(card);
  }

  sc("VIRUSTOTAL", function() {
    const vt = scanners.virustotal;
    if (!vt || vt.error) return { cls: "sc-na", text: (vt && vt.error && vt.error.includes("manquante")) ? "Cle manquante" : "Non disponible" };
    if (vt.malicious > 0) return { cls: "sc-infected", text: `${vt.malicious} detection(s)` };
    return { cls: "sc-clean", text: "Aucune detection" };
  });

  sc("MALWAREBAZAAR", function() {
    const mb = scanners.malwarebazaar;
    if (!mb || mb.error) return { cls: "sc-na", text: "N/A" };
    if (mb.found) return { cls: "sc-infected", text: mb.tags ? mb.tags.join(", ") : "Connu" };
    return { cls: "sc-clean", text: "N/A" };
  });

  sc("HYBRIDANALYSIS", function() {
    const ha = scanners.hybrid_analysis;
    if (!ha || ha.error) return { cls: "sc-na", text: (ha && ha.error && ha.error.includes("manquante")) ? "Cle manquante" : "Non disponible" };
    if (ha.malicious) return { cls: "sc-infected", text: `Score ${ha.threat_score || "?"}` };
    return { cls: "sc-clean", text: "Aucune menace" };
  });

  sc("CLAMAV", function() {
    const c = scanners.clamav;
    if (!c || c.error) return { cls: "sc-na", text: "Non disponible" };
    return c.infected ? { cls: "sc-infected", text: c.virus_name || "Infecte" } : { cls: "sc-clean", text: "Propre" };
  });

  sc("YARA", function() {
    const y = scanners.yara;
    if (!y) return { cls: "sc-na", text: "N/A" };
    if (y.warning) return { cls: "sc-na", text: "Aucune regle" };
    if (y.error)   return { cls: "sc-na", text: "Non disponible" };
    if (y.infected || (y.matches && y.matches.length > 0)) return { cls: "sc-infected", text: `${y.matches ? y.matches.length : 1} regle(s)` };
    return { cls: "sc-clean", text: "Aucune correspondance" };
  });

  sc("STATIQUE", function() {
    const s = scanners.static;
    if (!s || s.error) return { cls: "sc-na", text: "Non disponible" };
    const warns = (s.suspicious_strings ? s.suspicious_strings.length : 0) + (s.suspicious_sections ? s.suspicious_sections.length : 0);
    if (warns > 0) return { cls: "sc-warn", text: `${warns} indicateur(s)` };
    if (s.entropy > 7.2) return { cls: "sc-warn", text: `Entropie elevee (${s.entropy ? s.entropy.toFixed(2) : "?"})` };
    return { cls: "sc-clean", text: "Normal" };
  });

  sc("PE / EXE", function() {
    const pe = scanners.pe;
    if (!pe || pe.error) return { cls: "sc-na", text: "Non PE" };
    if (pe.packed || pe.suspicious) return { cls: "sc-warn", text: pe.packed ? "Packe" : "Suspect" };
    return { cls: "sc-clean", text: pe.is_dll ? "DLL" : "EXE" };
  });

  sc("OFFICE", function() {
    const o = scanners.office;
    if (!o || o.error) return { cls: "sc-na", text: "Non Office" };
    if (o.auto_exec)   return { cls: "sc-infected", text: "Macro auto-exec" };
    if (o.has_macros)  return { cls: "sc-warn",     text: "Macros presentes" };
    return { cls: "sc-clean", text: "Sans macro" };
  });

  sc("PDF", function() {
    const p = scanners.pdf;
    if (!p || p.error)              return { cls: "sc-na",       text: "Non PDF" };
    if (p.javascript || p.auto_action) return { cls: "sc-infected", text: p.javascript ? "JavaScript" : "Auto-action" };
    return { cls: "sc-clean", text: "Sans script" };
  });

  const extraDetails = document.getElementById("extraDetails");
  const toggleBtn    = document.getElementById("toggleDetails");

  const st   = scanners.static || {};
  const iocList = document.getElementById("iocList");
  const iocs = st.suspicious_strings || [];
  iocList.innerHTML = iocs.length
    ? iocs.map(function(s){ return `<span class="tag yellow">${s}</span>`; }).join(" ")
    : `<span class="tag green">Aucun indicateur suspect detecte</span>`;

  const hashes   = report.hashes || {};
  const hashRows = document.getElementById("hashRows");
  hashRows.innerHTML = "";
  [["MD5", hashes.md5], ["SHA1", hashes.sha1], ["SHA256", hashes.sha256]].forEach(function(pair) {
    if (!pair[1]) return;
    const row = document.createElement("div");
    row.className = "hash-row";
    row.innerHTML = `<span class="hl">${pair[0]}</span><span class="hash-val">${pair[1]}</span><button class="cpbtn" data-hash="${pair[1]}">copier</button>`;
    hashRows.appendChild(row);
  });

  const meta     = scanners.metadata || {};
  const metaDiv  = document.getElementById("metaContent");
  const metaFields = ["FileType","MIMEType","Author","Creator","Software","CreateDate","ModifyDate","OriginalFilename"];
  const metaLines  = metaFields.filter(function(k){ return meta[k]; }).map(function(k){ return `<b>${k}:</b> ${meta[k]}`; });
  metaDiv.innerHTML = metaLines.length ? metaLines.join("<br>") : "Aucune metadonnee notable";

  document.getElementById("entropyInfo").textContent =
    st.entropy != null
      ? `Entropie: ${st.entropy.toFixed(4)} - Ratio imprimable: ${((st.printable_ratio || 0) * 100).toFixed(1)}%`
      : "---";

  if (verdict !== "CLEAN") {
    extraDetails.style.display = "block";
    toggleBtn.textContent = "Masquer les details";
  }

  toggleBtn.addEventListener("click", function() {
    const visible = extraDetails.style.display !== "none";
    extraDetails.style.display = visible ? "none" : "block";
    toggleBtn.textContent = visible ? "Voir les details techniques" : "Masquer les details";
  });

  const btnDl = document.getElementById("btnDownload");
  if (verdict === "MALICIOUS") {
    btnDl.disabled = true;
    btnDl.textContent = "Fichier dangereux - telechargement bloque";
    btnDl.style.background = "#2a0f0f";
    btnDl.style.border = "1px solid #cf222e";
    btnDl.style.color = "#f85149";
  } else {
    btnDl.disabled = false;
    btnDl.addEventListener("click", function() { downloadFile(verdict); });
  }

  document.getElementById("btnClose").addEventListener("click", function() { window.close(); });

  // Bouton export HTML
  var btnExport = document.getElementById("btnExport");
  if (btnExport) {
    btnExport.style.display = "inline-block";
    btnExport.addEventListener("click", function() {
      var url = "http://localhost:8765/report/" + downloadId + "/export";
      browser.downloads.download({ url: url, saveAs: true });
    });
  }
}

async function downloadFile(verdict) {
  const btn = document.getElementById("btnDownload");
  btn.disabled    = true;
  btn.textContent = "Telechargement...";
  try {
    const res = await fetch(`${ORCHESTRATOR}/download/${downloadId}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob    = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    const fname   = decodeURIComponent(filename);
    const dlId    = await browser.downloads.download({ url: blobUrl, filename: fname, saveAs: true });
    const checkDone = setInterval(async function() {
      const items = await browser.downloads.search({ id: dlId });
      if (!items.length) { clearInterval(checkDone); return; }
      if (items[0].state === "complete" || items[0].state === "interrupted") {
        clearInterval(checkDone);
        URL.revokeObjectURL(blobUrl);
      }
    }, 500);
    btn.textContent      = "Fichier telecharge avec succes";
    btn.style.background = "#0a2018";
    btn.style.border     = "1px solid #1a7f37";
    btn.style.color      = "#3fb950";
  } catch (e) {
    btn.disabled    = false;
    btn.textContent = "Telecharger le fichier";
    alert("Erreur : " + e.message);
  }
}

document.addEventListener("click", function(e) {
  const btn = e.target.closest(".cpbtn");
  if (!btn) return;
  const hash = btn.getAttribute("data-hash");
  if (!hash) return;
  navigator.clipboard.writeText(hash).then(function() {
    btn.textContent = "copie";
    btn.classList.add("ok");
    setTimeout(function() { btn.textContent = "copier"; btn.classList.remove("ok"); }, 1500);
  });
});

function showError(msg) {
  document.getElementById("scanningView").style.display = "none";
  const view = document.getElementById("errorView");
  view.style.display = "block";
  view.innerHTML = `<strong>Erreur</strong><br/>${msg}`;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}