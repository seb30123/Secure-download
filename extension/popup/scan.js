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

  function sc(name, fn, detailFn) {
    const r = fn();
    const detail = detailFn ? detailFn() : null;
    const card = document.createElement("div");
    card.className = "scanner-card";
    card.innerHTML =
      `<div class="sc-name">${name} <span style="float:right;font-size:10px;color:#8b949e">▼</span></div>` +
      `<div class="sc-result ${r.cls}">${r.text}</div>` +
      `<div class="sc-detail">${detail || '<span class="det-none">Aucun detail disponible</span>'}</div>`;
    card.addEventListener("click", function() {
      card.classList.toggle("expanded");
      const arrow = card.querySelector(".sc-name span");
      if (arrow) arrow.textContent = card.classList.contains("expanded") ? "▲" : "▼";
    });
    grid.appendChild(card);
  }

  sc("VIRUSTOTAL", function() {
    const vt = scanners.virustotal;
    if (!vt || vt.error) return { cls: "sc-na", text: (vt && vt.error && vt.error.includes("manquante")) ? "Cle manquante" : "Non disponible" };
    if (vt.malicious > 0) return { cls: "sc-infected", text: `${vt.malicious} detection(s)` };
    return { cls: "sc-clean", text: "Aucune detection" };
  }, function() {
    const vt = scanners.virustotal;
    if (!vt || vt.error) return `<span class="det-none">${vt && vt.error ? vt.error : "Non disponible"}</span>`;
    var h = "";
    if (vt.malicious > 0)   h += `<div class="det-row"><span class="det-label">Malveillants :</span><span class="det-item"> ${vt.malicious} moteur(s)</span></div>`;
    if (vt.suspicious > 0)  h += `<div class="det-row"><span class="det-label">Suspects :</span><span class="det-warn"> ${vt.suspicious} moteur(s)</span></div>`;
    if (vt.harmless != null) h += `<div class="det-row"><span class="det-label">Propres :</span> ${vt.harmless}</div>`;
    if (vt.undetected != null) h += `<div class="det-row"><span class="det-label">Non detectes :</span> ${vt.undetected}</div>`;
    if (vt.names && vt.names.length) h += `<div class="det-row"><span class="det-label">Noms :</span> ${vt.names.join(", ")}</div>`;
    if (vt.permalink) h += `<div class="det-row"><a href="${vt.permalink}" target="_blank">Voir sur VirusTotal →</a></div>`;
    return h || `<span class="det-none">Aucune detection — fichier propre</span>`;
  });

  sc("MALWAREBAZAAR", function() {
    const mb = scanners.malwarebazaar;
    if (!mb || mb.error) return { cls: "sc-na", text: "N/A" };
    if (mb.found) return { cls: "sc-infected", text: mb.tags ? mb.tags.join(", ") : "Connu" };
    return { cls: "sc-clean", text: "N/A" };
  }, function() {
    const mb = scanners.malwarebazaar;
    if (!mb || mb.error) return `<span class="det-none">Hash inconnu de MalwareBazaar</span>`;
    if (!mb.found) return `<span class="det-none">Hash non present dans MalwareBazaar</span>`;
    var h = "";
    if (mb.signature)  h += `<div class="det-row"><span class="det-label">Signature :</span><span class="det-item"> ${mb.signature}</span></div>`;
    if (mb.file_type)  h += `<div class="det-row"><span class="det-label">Type :</span> ${mb.file_type}</div>`;
    if (mb.first_seen) h += `<div class="det-row"><span class="det-label">Premier vu :</span> ${mb.first_seen}</div>`;
    if (mb.tags && mb.tags.length) h += `<div class="det-row"><span class="det-label">Tags :</span><span class="det-item"> ${mb.tags.join(", ")}</span></div>`;
    if (mb.permalink)  h += `<div class="det-row"><a href="${mb.permalink}" target="_blank">Voir sur MalwareBazaar →</a></div>`;
    return h || `<span class="det-item">Fichier connu malveillant</span>`;
  });

  sc("HYBRIDANALYSIS", function() {
    const ha = scanners.hybrid_analysis;
    if (!ha || ha.error) return { cls: "sc-na", text: (ha && ha.error && ha.error.includes("manquante")) ? "Cle manquante" : "Non disponible" };
    if (ha.malicious) return { cls: "sc-infected", text: `Score ${ha.threat_score || "?"}` };
    return { cls: "sc-clean", text: "Aucune menace" };
  }, function() {
    const ha = scanners.hybrid_analysis;
    if (!ha || ha.error) return `<span class="det-none">${ha && ha.error ? ha.error : "Non disponible"}</span>`;
    var h = "";
    if (ha.threat_score != null) h += `<div class="det-row"><span class="det-label">Score de menace :</span><span class="${ha.malicious ? "det-item" : ""}"> ${ha.threat_score}/100</span></div>`;
    if (ha.verdict)    h += `<div class="det-row"><span class="det-label">Verdict :</span> ${ha.verdict}</div>`;
    if (ha.malware_family) h += `<div class="det-row"><span class="det-label">Famille :</span><span class="det-item"> ${ha.malware_family}</span></div>`;
    return h || `<span class="det-none">Aucune menace detectee</span>`;
  });

  sc("CLAMAV", function() {
    const c = scanners.clamav;
    if (!c || c.error) return { cls: "sc-na", text: "Non disponible" };
    return c.infected ? { cls: "sc-infected", text: c.virus_name || "Infecte" } : { cls: "sc-clean", text: "Propre" };
  }, function() {
    const c = scanners.clamav;
    if (!c || c.error) return `<span class="det-none">${c && c.error ? c.error : "Non disponible"}</span>`;
    if (c.infected) return `<div class="det-row"><span class="det-label">Virus detecte :</span><span class="det-item"> ${c.virus_name || "Inconnu"}</span></div>`;
    return `<span class="det-none">Aucun virus detecte — fichier propre</span>`;
  });

  sc("YARA", function() {
    const y = scanners.yara;
    if (!y) return { cls: "sc-na", text: "N/A" };
    if (y.warning) return { cls: "sc-na", text: "Aucune regle" };
    if (y.error)   return { cls: "sc-na", text: "Non disponible" };
    if (y.infected || (y.matches && y.matches.length > 0)) return { cls: "sc-infected", text: `${y.matches ? y.matches.length : 1} regle(s)` };
    return { cls: "sc-clean", text: "Aucune correspondance" };
  }, function() {
    const y = scanners.yara;
    if (!y || y.error || y.warning) return `<span class="det-none">Aucune regle YARA chargee</span>`;
    const matches = y.matches || [];
    if (!matches.length) return `<span class="det-none">Aucune regle YARA declenchee — fichier propre</span>`;
    return matches.map(function(m) {
      const name = (typeof m === "object" && m !== null) ? (m.rule || JSON.stringify(m)) : String(m);
      const tags = (m.tags && m.tags.length) ? ` <span style="color:#8b949e;font-size:10px">[${m.tags.join(", ")}]</span>` : "";
      const desc = (m.meta && (m.meta.description || m.meta.desc)) ? `<div style="margin-left:20px;color:#8b949e;font-size:11px">${m.meta.description || m.meta.desc}</div>` : "";
      return `<div class="det-row"><span class="det-item">⚑ ${name}</span>${tags}${desc}</div>`;
    }).join("");
  });

  sc("STATIQUE", function() {
    const s = scanners.static;
    if (!s || s.error) return { cls: "sc-na", text: "Non disponible" };
    const warns = (s.suspicious_strings ? s.suspicious_strings.length : 0) + (s.suspicious_sections ? s.suspicious_sections.length : 0);
    if (warns > 0) return { cls: "sc-warn", text: `${warns} indicateur(s)` };
    if (s.entropy > 7.2) return { cls: "sc-warn", text: `Entropie elevee (${s.entropy ? s.entropy.toFixed(2) : "?"})` };
    return { cls: "sc-clean", text: "Normal" };
  }, function() {
    const s = scanners.static;
    if (!s || s.error) return `<span class="det-none">Non disponible</span>`;
    var h = `<div class="det-row"><span class="det-label">Entropie :</span> ${s.entropy ? s.entropy.toFixed(4) : "?"} <span style="color:#8b949e;font-size:11px">(>7.5 = suspect)</span></div>`;
    h += `<div class="det-row"><span class="det-label">Ratio imprimable :</span> ${s.printable_ratio != null ? (s.printable_ratio*100).toFixed(1)+"%" : "?"}</div>`;
    const strs = s.suspicious_strings || [];
    if (strs.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Chaines suspectes :</span></div>`;
      strs.forEach(function(str) { h += `<div class="det-warn" style="margin-left:8px;font-family:monospace">${str}</div>`; });
    } else {
      h += `<div class="det-row"><span class="det-none">Aucune chaine suspecte</span></div>`;
    }
    const sects = s.suspicious_sections || [];
    if (sects.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Sections suspectes :</span></div>`;
      sects.forEach(function(s) { h += `<div class="det-warn" style="margin-left:8px">${s}</div>`; });
    }
    return h;
  });

  sc("PE / EXE", function() {
    const pe = scanners.pe;
    if (!pe || pe.error) return { cls: "sc-na", text: "Non PE" };
    if (pe.packed || pe.suspicious) return { cls: "sc-warn", text: pe.packed ? "Packe" : "Suspect" };
    return { cls: "sc-clean", text: pe.is_dll ? "DLL" : "EXE" };
  }, function() {
    const pe = scanners.pe;
    if (!pe || pe.error) return `<span class="det-none">Fichier non PE/EXE</span>`;
    var h = "";
    if (pe.is_dll) h += `<div class="det-row"><span class="det-label">Type :</span> DLL</div>`;
    if (pe.packed) h += `<div class="det-row"><span class="det-warn">⚠ Fichier packe (UPX/Themida/...)</span></div>`;
    if (pe.suspicious_imports && pe.suspicious_imports.length) {
      h += `<div class="det-row"><span class="det-label">Imports suspects :</span></div>`;
      pe.suspicious_imports.forEach(function(i) { h += `<div class="det-warn" style="margin-left:8px;font-family:monospace">${i}</div>`; });
    } else {
      h += `<div class="det-row"><span class="det-none">Aucun import suspect</span></div>`;
    }
    if (pe.compile_time) h += `<div class="det-row"><span class="det-label">Compile le :</span> ${pe.compile_time}</div>`;
    return h || `<span class="det-none">Fichier PE standard</span>`;
  });

  sc("OFFICE", function() {
    const o = scanners.office;
    if (!o || o.error) return { cls: "sc-na", text: "Non Office" };
    if (o.auto_exec)   return { cls: "sc-infected", text: "Macro auto-exec" };
    if (o.has_macros)  return { cls: "sc-warn",     text: "Macros presentes" };
    return { cls: "sc-clean", text: "Sans macro" };
  }, function() {
    const o = scanners.office;
    if (!o || o.error) return `<span class="det-none">Fichier non Office</span>`;
    var h = "";
    if (o.auto_exec) h += `<div class="det-row"><span class="det-item">⚑ Macro auto-exec detectee (s'execute a l'ouverture)</span></div>`;
    if (o.has_macros && !o.auto_exec) h += `<div class="det-row"><span class="det-warn">⚠ Macros VBA presentes</span></div>`;
    if (!o.has_macros) h += `<div class="det-none">Aucune macro — fichier propre</div>`;
    if (o.macros && o.macros.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Modules :</span></div>`;
      o.macros.forEach(function(m) { h += `<div class="det-warn" style="margin-left:8px">${m}</div>`; });
    }
    return h;
  });

  sc("PDF", function() {
    const p = scanners.pdf;
    if (!p || p.error)              return { cls: "sc-na",       text: "Non PDF" };
    if (p.javascript || p.auto_action) return { cls: "sc-infected", text: p.javascript ? "JavaScript" : "Auto-action" };
    return { cls: "sc-clean", text: "Sans script" };
  }, function() {
    const p = scanners.pdf;
    if (!p || p.error) return `<span class="det-none">Fichier non PDF</span>`;
    var h = "";
    if (p.javascript)   h += `<div class="det-row"><span class="det-item">⚑ JavaScript embarque</span></div>`;
    if (p.auto_action)  h += `<div class="det-row"><span class="det-item">⚑ Action automatique</span></div>`;
    if (p.embedded_files) h += `<div class="det-row"><span class="det-warn">⚠ Fichiers embarques : ${p.embedded_files}</span></div>`;
    if (p.pages != null)  h += `<div class="det-row"><span class="det-label">Pages :</span> ${p.pages}</div>`;
    if (!p.javascript && !p.auto_action) h += `<span class="det-none">Aucun element dangereux detecte</span>`;
    return h;
  });

  sc("PHISHING", function() {
    const p = scanners.phishing;
    if (!p || p.error) return { cls: "sc-na", text: "N/A" };
    if (p.verdict === "MALICIOUS")  return { cls: "sc-infected", text: "Phishing detecte !" };
    if (p.verdict === "SUSPICIOUS") return { cls: "sc-warn",     text: `Suspect (score ${p.phishing_score}/100)` };
    if (p.urls_found === 0)         return { cls: "sc-na",       text: "Aucune URL" };
    return { cls: "sc-clean", text: `${p.urls_found} URL(s) propres` };
  }, function() {
    const p = scanners.phishing;
    if (!p || p.error) return `<span class="det-none">${p && p.error ? p.error : "Non disponible"}</span>`;
    var h = `<div class="det-row"><span class="det-label">URLs trouvees :</span> ${p.urls_found || 0}</div>`;

    if (p.gsb_threats && p.gsb_threats.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Google Safe Browsing :</span></div>`;
      p.gsb_threats.forEach(function(t) {
        h += `<div class="det-item" style="margin-left:8px">&#128680; ${t.threat_type} — ${t.url.substring(0,60)}...</div>`;
      });
    }
    if (p.openphish_hits && p.openphish_hits.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">OpenPhish blacklist :</span></div>`;
      p.openphish_hits.forEach(function(d) {
        h += `<div class="det-item" style="margin-left:8px">&#128680; ${d}</div>`;
      });
    }
    if (p.brand_impersonation && p.brand_impersonation.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Imitation de marque :</span></div>`;
      p.brand_impersonation.forEach(function(b) {
        h += `<div class="det-warn" style="margin-left:8px">&#9888; ${b.domain} imite ${b.brand}</div>`;
      });
    }
    if (p.typosquatting && p.typosquatting.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Typosquatting :</span></div>`;
      p.typosquatting.forEach(function(t) {
        h += `<div class="det-warn" style="margin-left:8px">&#9888; ${t.domain} ressemble a ${t.looks_like}</div>`;
      });
    }
    if (p.phishing_keywords && p.phishing_keywords.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Mots-cles phishing :</span></div>`;
      p.phishing_keywords.slice(0,8).forEach(function(k) {
        h += `<div class="det-warn" style="margin-left:8px;font-family:monospace">${k}</div>`;
      });
    }
    if (!p.gsb_threats.length && !p.openphish_hits.length && !p.brand_impersonation.length && !p.phishing_keywords.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-none">Aucun indicateur de phishing detecte</span></div>`;
    }
    return h;
  });

  sc("ARCHIVE", function() {
    const a = scanners.archive;
    if (!a) return { cls: "sc-na", text: "Non archive" };
    if (a.error) return { cls: "sc-na", text: "Non archive" };
    if (a.encrypted) return { cls: "sc-warn", text: "Chiffree - non analysable" };
    if (a.verdict === "MALICIOUS")  return { cls: "sc-infected", text: `${a.files_infected ? a.files_infected.length : 0} infecte(s) / ${a.files_scanned || 0}` };
    if (a.verdict === "SUSPICIOUS") return { cls: "sc-warn",     text: `Suspect (score ${a.max_score || 0}/100)` };
    return { cls: "sc-clean", text: `${a.files_scanned || 0} fichier(s) propres` };
  }, function() {
    const a = scanners.archive;
    if (!a || a.error) return `<span class="det-none">Fichier non archive</span>`;
    if (a.encrypted)   return `<span class="det-warn">⚠ Archive chiffree — mot de passe requis, contenu non analysable</span>`;
    var h = `<div class="det-row"><span class="det-label">Fichiers analyses :</span> ${a.files_scanned || 0} / ${a.files_total || 0}</div>`;
    h += `<div class="det-row"><span class="det-label">Type :</span> ${a.archive_type || "?"}</div>`;
    if (a.files_infected && a.files_infected.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Infectes :</span></div>`;
      a.files_infected.forEach(function(f) { h += `<div class="det-item" style="margin-left:8px">🚨 ${f.name} — ${f.virus}</div>`; });
    }
    if (a.files_suspicious && a.files_suspicious.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Suspects :</span></div>`;
      a.files_suspicious.forEach(function(f) { h += `<div class="det-warn" style="margin-left:8px">⚠ ${f.name}</div>`; });
    }
    if (a.dangerous_extensions && a.dangerous_extensions.length) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-label">Extensions dangereuses :</span></div>`;
      a.dangerous_extensions.slice(0,10).forEach(function(f) { h += `<div class="det-warn" style="margin-left:8px">${f}</div>`; });
    }
    if (!a.files_infected && !a.files_suspicious) {
      h += `<div class="det-row" style="margin-top:6px"><span class="det-none">Aucune menace detectee dans l'archive</span></div>`;
    }
    return h;
  });

  const extraDetails = document.getElementById("extraDetails");
  const toggleBtn    = document.getElementById("toggleDetails");

  const st   = scanners.static || {};
  const iocList = document.getElementById("iocList");
  const iocs = st.suspicious_strings || [];
  iocList.innerHTML = iocs.length
    ? iocs.map(function(s){ return `<span class="tag yellow">${s}</span>`; }).join(" ")
    : `<span class="tag green">Aucun indicateur suspect detecte</span>`;

  // Détails archive
  const archSection = document.getElementById("archiveSection");
  const arch = scanners.archive;
  if (arch && !arch.error && archSection) {
    archSection.style.display = "block";
    var archHtml = "";
    if (arch.encrypted) {
      archHtml = `<span class="tag yellow">Archive chiffree — contenu non analysable</span>`;
    } else {
      if (arch.files_infected && arch.files_infected.length > 0) {
        archHtml += `<div style="margin-bottom:6px;color:#f85149;font-weight:600">Fichiers infectes :</div>`;
        arch.files_infected.forEach(function(f) {
          archHtml += `<div style="font-size:12px;margin-bottom:3px">🚨 <b>${f.name}</b> — ${f.virus}</div>`;
        });
      }
      if (arch.files_suspicious && arch.files_suspicious.length > 0) {
        archHtml += `<div style="margin-top:8px;margin-bottom:6px;color:#d29922;font-weight:600">Fichiers suspects :</div>`;
        arch.files_suspicious.forEach(function(f) {
          archHtml += `<div style="font-size:12px;margin-bottom:3px">⚠️ <b>${f.name}</b> — ${(f.rules||[]).join(", ")}</div>`;
        });
      }
      if (arch.dangerous_extensions && arch.dangerous_extensions.length > 0) {
        archHtml += `<div style="margin-top:8px;margin-bottom:4px;color:#8b949e;font-size:11px">Extensions dangereuses :</div>`;
        arch.dangerous_extensions.slice(0,10).forEach(function(f) {
          archHtml += `<span class="tag yellow">${f}</span> `;
        });
      }
      if (!archHtml) {
        archHtml = `<span class="tag green">${arch.files_scanned || 0} fichier(s) analyses — aucune menace</span>`;
      }
    }
    document.getElementById("archiveDetails").innerHTML = archHtml;
  }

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