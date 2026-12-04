/**
 * app.js — Shared utilities loaded on every page.
 * Handles: loader overlay, flash messages, history loader,
 * HTML escaping, typewriter effect.
 */

"use strict";

/* ── Loader ────────────────────────────────────────── */
function showLoader(msg) {
  document.getElementById("loaderText").textContent = msg || "PROCESSING...";
  document.getElementById("loadingOverlay").style.display = "flex";
}
function hideLoader() {
  document.getElementById("loadingOverlay").style.display = "none";
}

/* ── Escape HTML to prevent XSS ───────────────────── */
function esc(str) {
  if (str == null) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* ── Typewriter effect ────────────────────────────── */
function typewrite(el, text, speed = 20) {
  el.textContent = "";
  let i = 0;
  const t = setInterval(() => {
    if (i < text.length) { el.textContent += text[i++]; }
    else clearInterval(t);
  }, speed);
}

/* ── Scan history (shared across pages) ───────────── */
function loadHistory() {
  const el = document.getElementById("historyContent");
  if (!el) return;
  el.innerHTML = '<p class="muted">Loading...</p>';

  fetch("/api/history?limit=15")
    .then(r => {
      if (r.status === 401) {
        el.innerHTML = '<p class="muted">Login required to view history.</p>';
        return null;
      }
      return r.json();
    })
    .then(data => {
      if (!data) return;
      if (!data.items || data.items.length === 0) {
        el.innerHTML = '<p class="muted">No scans yet. Run your first scan above.</p>';
        // Update stat cards
        const t = document.getElementById("statTotal");
        const h = document.getElementById("statHigh");
        if (t) t.textContent = "0";
        if (h) h.textContent = "0";
        return;
      }

      // Update stat summary pills
      const total = data.items.length;
      const high  = data.items.filter(i => i.risk_level === "HIGH").length;
      const tEl   = document.getElementById("statTotal");
      const hEl   = document.getElementById("statHigh");
      if (tEl) tEl.textContent = total;
      if (hEl) hEl.textContent = high;



      el.innerHTML = data.items.map(item => {
        const d = new Date(item.created_at);
        const timeStr = isNaN(d) ? item.created_at : d.toLocaleString();

        const isPending = item.status === "pending" || item.status === "running";
        const isFailed = item.status === "failed";
        const isCompleted = !isPending && !isFailed;

        let scoreHtml = "";
        if (isPending) {
          scoreHtml = `<span class="hist-score PENDING" style="color:var(--warn)">${esc((item.status || "scanning").toUpperCase())}</span>`;
        } else if (isFailed) {
          scoreHtml = `<span class="hist-score HIGH" style="color:var(--danger)">FAILED</span>`;
        } else {
          scoreHtml = `<span class="hist-score ${esc(item.risk_level)}">${esc(item.risk_level)} — ${item.risk_score}</span>`;
        }

        let exportHtml = "";
        if (isCompleted) {
          exportHtml = `
            <a href="/api/export/${item.id}/json" class="export-btn" title="Export JSON">↓ JSON</a>
            <a href="/api/export/${item.id}/pdf"  class="export-btn" title="Export PDF">↓ PDF</a>
            <button class="export-btn delete-btn" onclick="deleteScan(${item.id})" title="Delete Scan" style="border-color: var(--danger); color: var(--danger); margin-left: 2px;">✖</button>
          `;
        } else {
          const badgeText = isPending ? (item.status || "scanning") : "failed";
          exportHtml = `
            <span class="muted" style="font-size:7.5pt; text-transform:uppercase; letter-spacing:1px; margin-right: 0.5rem;">${esc(badgeText)}</span>
            <button class="export-btn delete-btn" onclick="deleteScan(${item.id})" title="Delete Scan" style="border-color: var(--danger); color: var(--danger);">✖</button>
          `;
        }

        // Build brief module chips for completed scans
        let briefHtml = "";
        if (isCompleted && item.brief) {
          const b = item.brief;
          const chips = [];

          if (b.cve_count != null) {
            const cveColor = b.cve_count > 0 ? "#ff3860" : "#00ff88";
            chips.push(`<span style="background:rgba(255,56,96,0.12); border:1px solid ${cveColor}; color:${cveColor}; border-radius:4px; padding:0.08rem 0.45rem; font-size:7pt; font-family:var(--font-mono); white-space:nowrap;">🛑 ${b.cve_count} CVE${b.cve_count !== 1 ? "s" : ""}</span>`);
          }

          if (b.headers_present != null) {
            const total = (b.headers_present || 0) + (b.headers_missing || 0);
            const hColor = b.headers_missing > 0 ? "#ffb800" : "#00ff88";
            chips.push(`<span style="background:rgba(255,184,0,0.1); border:1px solid ${hColor}; color:${hColor}; border-radius:4px; padding:0.08rem 0.45rem; font-size:7pt; font-family:var(--font-mono); white-space:nowrap;">🛡 ${b.headers_present}/${total} Headers</span>`);
          }

          if (b.open_ports != null) {
            const pColor = b.open_ports > 0 ? "#c084fc" : "#64748b";
            chips.push(`<span style="background:rgba(192,132,252,0.1); border:1px solid ${pColor}; color:${pColor}; border-radius:4px; padding:0.08rem 0.45rem; font-size:7pt; font-family:var(--font-mono); white-space:nowrap;">⚡ ${b.open_ports} Port${b.open_ports !== 1 ? "s" : ""} Open</span>`);
          }

          if (b.subdomains != null) {
            const sColor = b.subdomains > 0 ? "#06b6d4" : "#64748b";
            chips.push(`<span style="background:rgba(6,182,212,0.1); border:1px solid ${sColor}; color:${sColor}; border-radius:4px; padding:0.08rem 0.45rem; font-size:7pt; font-family:var(--font-mono); white-space:nowrap;">🔗 ${b.subdomains} Subdomain${b.subdomains !== 1 ? "s" : ""}</span>`);
          }

          if (chips.length) {
            briefHtml = `<div style="display:flex; flex-wrap:wrap; gap:0.35rem; margin-top:0.3rem;">${chips.join("")}</div>`;
          }
        }

        return `
          <div class="history-row" style="flex-direction: column; align-items: flex-start; gap: 0.25rem; padding: 0.75rem 1rem;">
            <div style="display: flex; width: 100%; justify-content: space-between; align-items: center;">
              <span class="hist-host" style="font-weight: 600;">${esc(item.hostname)}</span>
              ${scoreHtml}
              <span class="hist-time">${esc(timeStr)}</span>
              <span class="hist-export">${exportHtml}</span>
            </div>
            ${briefHtml}
            ${isCompleted ? `
            <div style="display: flex; align-items: center; gap: 0.5rem; width: 100%; margin-top: 0.25rem;">
              <label style="display: flex; align-items: center; gap: 0.25rem; font-size: 7.5pt; color: var(--text-muted); cursor: pointer; margin: 0;">
                <input type="checkbox" name="compareScan" value="${item.id}" onclick="handleCompareSelect(this)" style="cursor: pointer; width: 12px; height: 12px; margin: 0;"/>
                Compare
              </label>
              <div style="display: flex; align-items: center; gap: 0.25rem; flex: 1; justify-content: flex-end;">
                <input type="text" id="tags-input-${item.id}" placeholder="Tags..." value="${esc(item.tags || '')}" style="background: var(--input-bg); border: 1px solid var(--border); border-radius: 4px; padding: 0.15rem 0.4rem; font-size: 7.5pt; color: var(--text); width: 140px;"/>
                <button onclick="saveScanTags(${item.id})" style="background: var(--primary); border: none; color: #fff; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 7.5pt; cursor: pointer;">Save</button>
              </div>
            </div>` : ''}
          </div>`;

      }).join("");
    })
    .catch(() => {
      if (el) el.innerHTML = '<p class="muted">Failed to load history.</p>';
    });
}

/* ── Delete scan / history ───────────────────────── */
window.deleteScan = function(scanId) {
  if (!confirm("Are you sure you want to delete this scan from history?")) {
    return;
  }
  fetch(`/api/history/${scanId}`, {
    method: "DELETE"
  })
    .then(r => r.json())
    .then(data => {
      if (data.ok) {
        loadHistory();
        // If we have an analytics tab active or loaded, we should reload analytics too!
        if (typeof loadAnalytics === "function" && document.getElementById("analyticsView").style.display !== "none") {
          loadAnalytics();
        }
      } else {
        alert("Error: " + (data.error || "Could not delete scan."));
      }
    })
    .catch(() => alert("Network error."));
};

window.clearHistory = function() {
  if (!confirm("Are you sure you want to clear your entire scan history? This cannot be undone.")) {
    return;
  }
  fetch("/api/history/clear", {
    method: "DELETE"
  })
    .then(r => r.json())
    .then(data => {
      if (data.ok) {
        loadHistory();
        if (typeof loadAnalytics === "function" && document.getElementById("analyticsView").style.display !== "none") {
          loadAnalytics();
        }
      } else {
        alert("Error: " + (data.error || "Could not clear history."));
      }
    })
    .catch(() => alert("Network error."));
};

/* ── Auto-load history on dashboard ──────────────── */
document.addEventListener("DOMContentLoaded", () => {
  if (document.getElementById("historyContent")) loadHistory();
});

/* ── Dark/Light Theme Toggle ─────────────────────── */
window.toggleTheme = function() {
  const currentTheme = document.documentElement.getAttribute("data-theme") || "dark";
  const newTheme = currentTheme === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", newTheme);
  localStorage.setItem("theme", newTheme);
  
  const canvas = document.getElementById("bg-canvas");
  if (canvas) {
    canvas.style.display = newTheme === "light" ? "none" : "";
  }
};

// Apply background canvas visibility on load based on theme
document.addEventListener("DOMContentLoaded", () => {
  const currentTheme = localStorage.getItem("theme") || "dark";
  const canvas = document.getElementById("bg-canvas");
  if (canvas) {
    canvas.style.display = currentTheme === "light" ? "none" : "";
  }
});

/* ── Scan Tag Save ──────────────────────────────── */
window.saveScanTags = async function(scanId) {
  const input = document.getElementById(`tags-input-${scanId}`);
  if (!input) return;
  const tags = input.value.trim();
  try {
    const res = await fetch(`/api/scan/${scanId}/tags`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tags })
    });
    const d = await res.json();
    if (d.ok) {
      loadHistory();
    } else {
      alert("Failed to save tags: " + (d.error || ""));
    }
  } catch {
    alert("Network error saving tags.");
  }
};

/* ── Scan Comparison and Diffing ─────────────────── */
let selectedCompareIds = [];
window.handleCompareSelect = function(cb) {
  const id = parseInt(cb.value);
  if (cb.checked) {
    if (selectedCompareIds.length >= 2) {
      alert("You can only compare two completed scans at a time.");
      cb.checked = false;
      return;
    }
    selectedCompareIds.push(id);
  } else {
    selectedCompareIds = selectedCompareIds.filter(x => x !== id);
  }
  
  // Show/Hide floating comparison trigger bar
  const trigger = document.getElementById("compareTriggerBar");
  if (trigger) {
    trigger.style.display = selectedCompareIds.length === 2 ? "flex" : "none";
  }
};

window.triggerScanComparison = async function() {
  if (selectedCompareIds.length !== 2) return;
  showLoader("COMPILING MATRIX...");
  try {
    const res = await fetch(`/api/diff?scan_a=${selectedCompareIds[0]}&scan_b=${selectedCompareIds[1]}`);
    const d = await res.json();
    hideLoader();
    if (d.ok) {
      renderCompareModal(d.diff);
    } else {
      alert("Comparison failed: " + (d.error || ""));
    }
  } catch {
    hideLoader();
    alert("Network error during comparison.");
  }
};

window.renderCompareModal = function(diff) {
  const existing = document.getElementById("compareModalOverlay");
  if (existing) existing.remove();
  
  const modal = document.createElement("div");
  modal.id = "compareModalOverlay";
  modal.style = "position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; background: rgba(0,0,0,0.85); z-index: 10000; display: flex; align-items: center; justify-content: center; backdrop-filter: blur(8px);";
  
  const sd = diff.score_delta;
  const scoreClass = sd < 0 ? "danger" : sd > 0 ? "success" : "warn";
  const scoreSign = sd > 0 ? "+" : "";

  modal.innerHTML = `
    <div class="card" style="width: 580px; max-width: 95%; max-height: 85vh; display: flex; flex-direction: column; overflow: hidden; border: 1px solid var(--border);">
      <div class="card-header" style="display: flex; justify-content: space-between; align-items: center;">
        <span class="card-title">🔍 Scan Comparison Matrix</span>
        <button onclick="document.getElementById('compareModalOverlay').remove()" style="background: none; border: none; color: var(--text-muted); font-size: 1.2rem; cursor: pointer;">✖</button>
      </div>
      <div style="padding: 1.25rem; overflow-y: auto; display: flex; flex-direction: column; gap: 1rem; font-size: 0.85rem; color: var(--text);">
        
        <div style="display: flex; justify-content: space-around; align-items: center; border: 1px solid var(--border); padding: 0.75rem; border-radius: 8px; background: rgba(255,255,255,0.02);">
          <div style="text-align: center;">
            <div style="font-weight: bold; font-size: 0.95rem; color: var(--primary);">Scan A (#${diff.scan_a.id})</div>
            <div style="font-size: 0.75rem; color: var(--text-muted);">${diff.scan_a.created_at.slice(0, 16).replace('T', ' ')}</div>
            <div style="font-weight: 800; font-size: 1.3rem; margin-top: 0.25rem; color: var(--text);">${diff.scan_a.risk_score}</div>
          </div>
          <div style="text-align: center;">
            <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 1px;">Score Delta</div>
            <div class="${scoreClass}" style="font-weight: 800; font-size: 1.6rem; color: ${sd > 0 ? 'var(--success)' : sd < 0 ? 'var(--danger)' : 'var(--warn)'}">${scoreSign}${sd}</div>
          </div>
          <div style="text-align: center;">
            <div style="font-weight: bold; font-size: 0.95rem; color: var(--secondary);">Scan B (#${diff.scan_b.id})</div>
            <div style="font-size: 0.75rem; color: var(--text-muted);">${diff.scan_b.created_at.slice(0, 16).replace('T', ' ')}</div>
            <div style="font-weight: 800; font-size: 1.3rem; margin-top: 0.25rem; color: var(--text);">${diff.scan_b.risk_score}</div>
          </div>
        </div>

        <div>
          <div style="font-weight: bold; text-transform: uppercase; font-size: 7.5pt; color: var(--text-muted); border-bottom: 1px solid var(--border); padding-bottom: 0.25rem; margin-bottom: 0.4rem; letter-spacing:0.5px;">Port Scan Delta</div>
          ${diff.ports.added.length ? `<div style="color: var(--success); margin-bottom: 0.25rem;">➕ <strong>Added Ports (Now Open):</strong> ${diff.ports.added.join(', ')}</div>` : ''}
          ${diff.ports.removed.length ? `<div style="color: var(--danger); margin-bottom: 0.25rem;">➖ <strong>Closed Ports (Now Closed):</strong> ${diff.ports.removed.join(', ')}</div>` : ''}
          ${(!diff.ports.added.length && !diff.ports.removed.length) ? '<div class="muted">No port changes detected.</div>' : ''}
        </div>

        <div>
          <div style="font-weight: bold; text-transform: uppercase; font-size: 7.5pt; color: var(--text-muted); border-bottom: 1px solid var(--border); padding-bottom: 0.25rem; margin-bottom: 0.4rem; letter-spacing:0.5px;">Security Headers Delta</div>
          ${diff.headers.now_present.length ? `<div style="color: var(--success); margin-bottom: 0.25rem;">🛡 <strong>Newly Implemented:</strong> ${diff.headers.now_present.join(', ')}</div>` : ''}
          ${diff.headers.now_missing.length ? `<div style="color: var(--danger); margin-bottom: 0.25rem;">⚠ <strong>Removed / Missing:</strong> ${diff.headers.now_missing.join(', ')}</div>` : ''}
          ${(!diff.headers.now_present.length && !diff.headers.now_missing.length) ? '<div class="muted">No security header changes detected.</div>' : ''}
        </div>

      </div>
    </div>
  `;
  document.body.appendChild(modal);
};


