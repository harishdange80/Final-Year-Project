/**
 * scanner.js — Scan form logic and result rendering.
 * Loaded only on the dashboard page.
 */

"use strict";

let _lastScanId = null; // track latest scan ID for export

/* ── Chart.js instances ──────────────────────────── */
let _trendChart        = null;
let _distributionChart = null;
let _targetsChart      = null;

/* ── Tab switching ───────────────────────────────── */
function switchTab(tab) {
  const scanView      = document.getElementById("scanConsoleView");
  const analyticsView = document.getElementById("analyticsView");
  const btnScan       = document.getElementById("tabBtnScan");
  const btnAnalytics  = document.getElementById("tabBtnAnalytics");

  if (tab === "analytics") {
    if (scanView)      scanView.style.display      = "none";
    if (analyticsView) analyticsView.style.display = "";
    if (btnScan)       btnScan.classList.remove("active");
    if (btnAnalytics)  btnAnalytics.classList.add("active");
    // Trigger a fresh analytics render if we have history data
    loadAnalytics();
  } else {
    if (scanView)      scanView.style.display      = "";
    if (analyticsView) analyticsView.style.display = "none";
    if (btnScan)       btnScan.classList.add("active");
    if (btnAnalytics)  btnAnalytics.classList.remove("active");
  }
}

/* ── Analytics data fetch + chart render ─────────── */
let _cveChart         = null;
let _headersChart     = null;
let _portsChart       = null;

function loadAnalytics() {
  fetch("/api/history?limit=100")
    .then(r => r.json())
    .then(data => {
      const items = (data.items || []).filter(i =>
        i.status === "completed" || (!i.status && i.risk_score != null)
      );
      renderAnalytics(items);
    })
    .catch(() => {});
}

function renderAnalytics(items) {
  const total = items.length;

  // ── Chart.js global defaults ──
  const isLight = document.documentElement.getAttribute("data-theme") === "light";
  Chart.defaults.color = isLight ? "#475569" : "#94a3b8";
  Chart.defaults.font.family = "'Inter', sans-serif";
  const gridColor = isLight ? "rgba(0, 0, 0, 0.06)" : "rgba(255, 255, 255, 0.05)";

  // ─── Colour palette ───────────────────────────────
  const cCyan    = "#06b6d4";
  const cGreen   = "#10b981";
  const cWarn    = "#f59e0b";
  const cDanger  = "#ef4444";
  const cPurple  = "#a855f7";
  const cIndigo  = "#6366f1";

  // ── Common tooltip style ──────────────────────────
  const tooltipDefaults = {
    backgroundColor: isLight ? "#ffffff" : "#0f172a",
    titleColor: isLight ? "#0f172a" : "#ffffff",
    bodyColor: isLight ? "#334155" : "#cbd5e1",
    borderColor: isLight ? "#cbd5e1" : "#1e293b",
    borderWidth: 1,
    padding: 8,
    cornerRadius: 6,
  };

  // ════════════════════════════════════════════════
  // METRIC CARDS
  // ════════════════════════════════════════════════
  const low     = items.filter(i => i.risk_level === "LOW").length;
  const med     = items.filter(i => i.risk_level === "MEDIUM").length;
  const high    = items.filter(i => i.risk_level === "HIGH").length;
  const medHigh = med + high;
  const avgScore = total
    ? Math.round(items.reduce((s, i) => s + (i.risk_score || 0), 0) / total)
    : 0;

  // Average Score – text
  const avgEl = document.getElementById("metricAvgScore");
  if (avgEl) avgEl.textContent = total ? avgScore : "—";

  // SVG ring gauge animation
  const arc = document.getElementById("avgScoreArc");
  if (arc && total) {
    const circumference = 226.2;
    const offset = circumference - (avgScore / 100) * circumference;
    setTimeout(() => { arc.style.strokeDashoffset = offset; }, 80);
    // Update stroke colour based on score
    arc.style.stroke = avgScore >= 80 ? cGreen : avgScore >= 50 ? cWarn : cDanger;
  }

  const labelEl = document.getElementById("avgScoreLabel");
  const descEl  = document.getElementById("avgScoreDesc");
  if (labelEl && total) {
    if (avgScore >= 80)      { labelEl.textContent = "Good"; labelEl.style.color = cGreen; }
    else if (avgScore >= 50) { labelEl.textContent = "Moderate"; labelEl.style.color = cWarn; }
    else                     { labelEl.textContent = "Critical"; labelEl.style.color = cDanger; }
  }
  if (descEl && total) {
    descEl.textContent = `Based on ${total} completed scan${total !== 1 ? "s" : ""}`;
  }

  // Risk distribution bars
  const setBar = (id, count, color) => {
    const el = document.getElementById(id);
    if (el && total) setTimeout(() => { el.style.width = `${Math.round((count / total) * 100)}%`; }, 100);
  };
  const setTxt = (id, val) => { const e = document.getElementById(id); if (e) e.textContent = total ? val : "—"; };

  setTxt("metricLowRisk",    low);
  setTxt("metricMedRisk",    med);
  setTxt("metricMedHighRisk", medHigh);
  setBar("barLow",  low,  cGreen);
  setBar("barMed",  med,  cWarn);
  setBar("barHigh", high, cDanger);

  // CVE totals from brief
  const withBrief = items.filter(i => i.brief && i.brief.cve_count != null);
  const totalCve  = withBrief.reduce((s, i) => s + (i.brief.cve_count || 0), 0);
  const cveEl     = document.getElementById("metricTotalCve");
  const cveBdEl   = document.getElementById("metricCveBreakdown");
  const cveBarEl  = document.getElementById("cveScoreBar");
  if (cveEl)  cveEl.textContent  = withBrief.length ? totalCve : "—";
  if (cveBdEl && withBrief.length) {
    const avgCve = (totalCve / withBrief.length).toFixed(1);
    cveBdEl.textContent = `avg ${avgCve} per scan · ${withBrief.length} analysed`;
  }
  if (cveBarEl && totalCve > 0) {
    const maxCve = 50; // cap for visual
    setTimeout(() => { cveBarEl.style.width = `${Math.min(100, (totalCve / maxCve) * 100)}%`; }, 100);
  }

  // Doughnut center
  const distCenter = document.getElementById("distCenterNum");
  if (distCenter) distCenter.textContent = total || "—";

  if (!total) return;

  // ════════════════════════════════════════════════
  // 1. RISK SCORE TREND (enhanced gradient line)
  // ════════════════════════════════════════════════
  const trendCanvas = document.getElementById("trendChart");
  if (trendCanvas) {
    const sorted = [...items].sort((a, b) => new Date(a.created_at) - new Date(b.created_at)).slice(-30);
    const trendLabels = sorted.map(i => {
      const d = new Date(i.created_at);
      return isNaN(d) ? i.created_at : `${d.getDate()}/${d.getMonth()+1}`;
    });
    const trendScores = sorted.map(i => i.risk_score || 0);

    const ctx = trendCanvas.getContext("2d");
    const gradient = ctx.createLinearGradient(0, 0, 0, 240);
    gradient.addColorStop(0, "rgba(99,102,241,0.35)");
    gradient.addColorStop(1, "rgba(99,102,241,0)");

    if (_trendChart) { _trendChart.destroy(); }
    _trendChart = new Chart(trendCanvas, {
      type: "line",
      data: {
        labels: trendLabels,
        datasets: [{
          label: "Risk Score",
          data: trendScores,
          borderColor: cIndigo,
          backgroundColor: gradient,
          borderWidth: 2,
          pointBackgroundColor: trendScores.map(s => s >= 80 ? cDanger : s >= 50 ? cWarn : cGreen),
          pointBorderColor: "#0f172a",
          pointBorderWidth: 2,
          pointRadius: 4,
          pointHoverRadius: 7,
          tension: 0.42,
          fill: true,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        animation: { duration: 900, easing: "easeInOutQuart" },
        plugins: {
          legend: { display: false },
          tooltip: { ...tooltipDefaults,
            callbacks: {
              title: ctx => `Scan on ${ctx[0].label}`,
              label: ctx => ` Risk Score: ${ctx.parsed.y}/100`
            }
          }
        },
        scales: {
          x: { grid: { color: gridColor }, ticks: { maxTicksLimit: 8, maxRotation: 30, font: { size: 9 } } },
          y: { min: 0, max: 100, grid: { color: gridColor },
               ticks: { stepSize: 20, font: { size: 9 },
                 callback: v => v === 0 ? "0" : v === 100 ? "100" : v }
          },
        },
      },
    });
  }

  // ════════════════════════════════════════════════
  // 2. RISK LEVEL DISTRIBUTION (doughnut enhanced)
  // ════════════════════════════════════════════════
  const distCanvas = document.getElementById("distributionChart");
  if (distCanvas) {
    if (_distributionChart) { _distributionChart.destroy(); }
    _distributionChart = new Chart(distCanvas, {
      type: "doughnut",
      data: {
        labels: ["HIGH", "MEDIUM", "LOW"],
        datasets: [{
          data: [high, med, low],
          backgroundColor: ["rgba(255,56,96,0.75)", "rgba(255,184,0,0.75)", "rgba(0,255,136,0.75)"],
          borderColor: ["#ff3860", "#ffb800", "#00ff88"],
          borderWidth: 2,
          hoverOffset: 10,
          hoverBorderWidth: 3,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        cutout: "68%",
        animation: { animateRotate: true, duration: 900 },
        plugins: {
          legend: { position: "bottom", labels: { padding: 14, font: { size: 10 }, boxWidth: 12 } },
          tooltip: { ...tooltipDefaults, callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed} scans` } },
        },
      },
    });
  }

  // ════════════════════════════════════════════════
  // 3. CVE COUNT PER SCAN (bar chart)
  // ════════════════════════════════════════════════
  const cveCanvas = document.getElementById("cveChart");
  if (cveCanvas && withBrief.length) {
    const cveSorted = [...withBrief]
      .sort((a, b) => new Date(a.created_at) - new Date(b.created_at))
      .slice(-15);
    const cveLabels = cveSorted.map(i => {
      const d = new Date(i.created_at);
      return isNaN(d) ? i.hostname : `${d.getDate()}/${d.getMonth()+1}`;
    });
    const cveCounts = cveSorted.map(i => i.brief.cve_count || 0);
    const cveColors = cveCounts.map(c => c === 0 ? "rgba(0,255,136,0.6)" : c < 5 ? "rgba(255,184,0,0.7)" : "rgba(255,56,96,0.75)");

    if (_cveChart) { _cveChart.destroy(); }
    _cveChart = new Chart(cveCanvas, {
      type: "bar",
      data: {
        labels: cveLabels,
        datasets: [{
          label: "CVEs Found",
          data: cveCounts,
          backgroundColor: cveColors,
          borderColor: cveColors.map(c => c.replace("0.6","1").replace("0.7","1").replace("0.75","1")),
          borderWidth: 1.5,
          borderRadius: 4,
          borderSkipped: false,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        animation: { duration: 800 },
        plugins: {
          legend: { display: false },
          tooltip: { ...tooltipDefaults, callbacks: { label: ctx => ` ${ctx.parsed.y} CVE${ctx.parsed.y !== 1 ? "s" : ""}` } }
        },
        scales: {
          x: { grid: { display: false }, ticks: { font: { size: 8 }, maxRotation: 35 } },
          y: { beginAtZero: true, grid: { color: gridColor }, ticks: { stepSize: 1, precision: 0, font: { size: 9 } } },
        },
      },
    });
  } else if (cveCanvas) {
    const ctx2 = cveCanvas.getContext("2d");
    ctx2.fillStyle = "rgba(148,163,184,0.4)";
    ctx2.font = "13px Inter, sans-serif";
    ctx2.textAlign = "center";
    ctx2.fillText("No CVE data available yet", cveCanvas.width / 2, cveCanvas.height / 2);
  }

  // ════════════════════════════════════════════════
  // 4. SECURITY HEADERS COMPLIANCE (horizontal bar)
  // ════════════════════════════════════════════════
  const hdrsCanvas = document.getElementById("headersChart");
  if (hdrsCanvas && withBrief.length) {
    const withHdrs = withBrief.filter(i => i.brief.headers_present != null);
    const avgPresent = withHdrs.length
      ? withHdrs.reduce((s, i) => s + (i.brief.headers_present || 0), 0) / withHdrs.length
      : 0;
    const avgMissing = withHdrs.length
      ? withHdrs.reduce((s, i) => s + (i.brief.headers_missing || 0), 0) / withHdrs.length
      : 0;
    const total7 = 7; // total security headers we check

    // Per-scan compliance % for a trend-like bar
    const hdrSorted = [...withHdrs]
      .sort((a, b) => new Date(a.created_at) - new Date(b.created_at))
      .slice(-12);
    const hdrLabels = hdrSorted.map(i => {
      const d = new Date(i.created_at);
      return isNaN(d) ? i.hostname : `${d.getDate()}/${d.getMonth()+1}`;
    });
    const hdrPct = hdrSorted.map(i => {
      const tot = (i.brief.headers_present || 0) + (i.brief.headers_missing || 0);
      return tot ? Math.round((i.brief.headers_present / tot) * 100) : 0;
    });
    const hdrColors = hdrPct.map(p => p >= 80 ? "rgba(0,255,136,0.7)" : p >= 50 ? "rgba(255,184,0,0.7)" : "rgba(255,56,96,0.7)");

    if (_headersChart) { _headersChart.destroy(); }
    _headersChart = new Chart(hdrsCanvas, {
      type: "bar",
      data: {
        labels: hdrLabels,
        datasets: [{
          label: "Header Compliance %",
          data: hdrPct,
          backgroundColor: hdrColors,
          borderColor: hdrColors.map(c => c.replace("0.7","1")),
          borderWidth: 1.5,
          borderRadius: 4,
          borderSkipped: false,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        animation: { duration: 800 },
        plugins: {
          legend: { display: false },
          tooltip: { ...tooltipDefaults, callbacks: { label: ctx => ` ${ctx.parsed.y}% headers compliant` } }
        },
        scales: {
          x: { grid: { display: false }, ticks: { font: { size: 8 }, maxRotation: 35 } },
          y: { min: 0, max: 100, grid: { color: gridColor }, ticks: { stepSize: 25, font: { size: 9 }, callback: v => v + "%" } },
        },
      },
    });
  }

  // ════════════════════════════════════════════════
  // 5. OPEN PORTS PER SCAN (bar)
  // ════════════════════════════════════════════════
  const portsCanvas = document.getElementById("portsChart");
  if (portsCanvas) {
    const withPorts = withBrief.filter(i => i.brief.open_ports != null);
    const portsSorted = [...withPorts]
      .sort((a, b) => new Date(a.created_at) - new Date(b.created_at))
      .slice(-12);
    if (portsSorted.length) {
      const pLabels = portsSorted.map(i => {
        const d = new Date(i.created_at);
        return isNaN(d) ? i.hostname : `${d.getDate()}/${d.getMonth()+1}`;
      });
      const pData   = portsSorted.map(i => i.brief.open_ports || 0);
      const pColors = pData.map(p => p === 0 ? "rgba(0,255,136,0.6)" : p <= 3 ? "rgba(192,132,252,0.7)" : "rgba(255,56,96,0.7)");

      if (_portsChart) { _portsChart.destroy(); }
      _portsChart = new Chart(portsCanvas, {
        type: "bar",
        data: {
          labels: pLabels,
          datasets: [{
            label: "Open Ports",
            data: pData,
            backgroundColor: pColors,
            borderColor: pColors.map(c => c.replace("0.6","1").replace("0.7","1")),
            borderWidth: 1.5,
            borderRadius: 4,
            borderSkipped: false,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          animation: { duration: 800 },
          plugins: {
            legend: { display: false },
            tooltip: { ...tooltipDefaults, callbacks: { label: ctx => ` ${ctx.parsed.y} open port${ctx.parsed.y !== 1 ? "s" : ""}` } }
          },
          scales: {
            x: { grid: { display: false }, ticks: { font: { size: 8 }, maxRotation: 35 } },
            y: { beginAtZero: true, grid: { color: gridColor }, ticks: { stepSize: 1, precision: 0, font: { size: 9 } } },
          },
        },
      });
    }
  }

  // ════════════════════════════════════════════════
  // 6. MOST SCANNED TARGETS (horizontal bar)
  // ════════════════════════════════════════════════
  const targetsCanvas = document.getElementById("targetsChart");
  if (targetsCanvas) {
    const hostCount = {};
    items.forEach(i => {
      const h = i.hostname || "unknown";
      hostCount[h] = (hostCount[h] || 0) + 1;
    });
    const sorted2    = Object.entries(hostCount).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const tLabels    = sorted2.map(([h]) => h);
    const tData      = sorted2.map(([, c]) => c);
    const palette    = [cCyan, cGreen, cWarn, cPurple, cDanger, cIndigo, "#f97316", "#ec4899", "#14b8a6", "#8b5cf6"];
    const tColors    = tData.map((_, i2) => palette[i2 % palette.length]);

    if (_targetsChart) { _targetsChart.destroy(); }
    _targetsChart = new Chart(targetsCanvas, {
      type: "bar",
      data: {
        labels: tLabels,
        datasets: [{
          label: "Scan Count",
          data: tData,
          backgroundColor: tColors.map(c => c + "99"),
          borderColor: tColors,
          borderWidth: 1.5,
          borderRadius: 4,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true, maintainAspectRatio: false,
        animation: { duration: 900, easing: "easeInOutQuart" },
        plugins: {
          legend: { display: false },
          tooltip: { ...tooltipDefaults, callbacks: { label: ctx => ` ${ctx.parsed.x} scan${ctx.parsed.x !== 1 ? "s" : ""}` } },
        },
        scales: {
          x: { beginAtZero: true, grid: { color: gridColor }, ticks: { stepSize: 1, precision: 0, font: { size: 9 } } },
          y: { grid: { display: false }, ticks: { font: { size: 9 } } },
        },
      },
    });
  }
}



/* ── Option helpers ──────────────────────────────── */
function getOptions() {
  return {
    ports:       document.getElementById("opt-ports")?.checked      ?? true,
    headers:     document.getElementById("opt-headers")?.checked    ?? true,
    tech:        document.getElementById("opt-tech")?.checked       ?? true,
    subdomains:  document.getElementById("opt-subdomains")?.checked ?? true,
    directories: document.getElementById("opt-dirs")?.checked       ?? false,
    ssl:         document.getElementById("opt-ssl")?.checked        ?? false,
    dns:         document.getElementById("opt-dns")?.checked        ?? false,
    robots:      document.getElementById("opt-robots")?.checked     ?? false,
    whois:       document.getElementById("opt-whois")?.checked      ?? true,
    cve:         document.getElementById("opt-cve")?.checked        ?? true,
    full_ports:  document.getElementById("opt-full-ports")?.checked ?? false,
    cookies:     document.getElementById("opt-cookies")?.checked    ?? true,
    cors:        document.getElementById("opt-cors")?.checked       ?? true,
  };
}

/* ── Console logging helpers ─────────────────────── */
let _lastConsoleMsg = "";
function initConsoleLog(target) {
  const card = document.getElementById("scanConsoleCard");
  const logs = document.getElementById("scanConsoleLogs");
  if (card) card.style.display = "";
  if (logs) {
    logs.innerHTML = `<div style="color:var(--text-muted); margin-bottom: 0.25rem;">[${new Date().toLocaleTimeString()}] [SYSTEM] Target deployed: <strong>${esc(target)}</strong></div>`;
  }
  _lastConsoleMsg = "";
}

function appendConsoleLog(type, msg) {
  const logs = document.getElementById("scanConsoleLogs");
  if (!logs || !msg || msg === _lastConsoleMsg) return;
  _lastConsoleMsg = msg;
  
  let prefix = "[•]";
  let color = "#00ffcc";
  if (type === "success") {
    prefix = "[✓]";
    color = "#00ff88";
  } else if (type === "error" || type === "failed") {
    prefix = "[✗]";
    color = "#ff3860";
  }
  
  const div = document.createElement("div");
  div.style.marginBottom = "0.25rem";
  div.innerHTML = `<span style="color:var(--text-muted);">[${new Date().toLocaleTimeString()}]</span> <span style="color:${color};">${prefix} ${esc(msg)}</span>`;
  logs.appendChild(div);
  logs.scrollTop = logs.scrollHeight;
}

/* ── Error / success helpers ─────────────────────── */
function showError(msg) {
  const el = document.getElementById("inputError");
  el.textContent = "⚠ " + msg;
  el.style.display = "block";
  setTimeout(() => { el.style.display = "none"; }, 6000);
}
function clearError() {
  document.getElementById("inputError").style.display = "none";
}
function setScanStatus(text, color) {
  const el = document.getElementById("scanStatus");
  if (!el) return;
  el.textContent = text;
  el.style.color = color || "";
}

/* ── Enter key triggers scan ─────────────────────── */
document.getElementById("urlInput")?.addEventListener("keydown", e => {
  if (e.key === "Enter") startScan();
});

/* ── Main scan function ──────────────────────────── */
async function startScan() {
  const raw = (document.getElementById("urlInput")?.value || "").trim();
  if (!raw) { showError("Target URL is required."); return; }

  clearError();
  const btn = document.getElementById("scanBtn");
  if (btn) btn.disabled = true;
  setScanStatus("● QUEUED", "var(--warn)");
  showLoader("QUEUING TASK...");
  initConsoleLog(raw);
  appendConsoleLog("info", "Queueing security scan task...");

  try {
    const res  = await fetch("/api/scan", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ url: raw, options: getOptions() }),
    });

    const data = await res.json();
    if (!res.ok || !data.ok) {
      const err = data.error || "Scan failed. Check the URL and try again.";
      showError(err);
      setScanStatus("● ERROR", "var(--danger)");
      appendConsoleLog("error", "Failed to queue task: " + err);
      hideLoader();
      if (btn) btn.disabled = false;
      return;
    }

    setScanStatus("● SCANNING", "var(--warn)");
    appendConsoleLog("info", "Scan task authorized. Initiating engine...");
    streamScanStatus(data.scan_id);

  } catch (err) {
    showError("Network error — is the server running?");
    setScanStatus("● ERROR", "var(--danger)");
    appendConsoleLog("error", "Network error while contacting scan daemon.");
    hideLoader();
    if (btn) btn.disabled = false;
  }
}

function streamScanStatus(scanId) {
  const btn = document.getElementById("scanBtn");
  const source = new EventSource(`/api/scan/${scanId}/stream`);

  source.onmessage = function(event) {
    const data = JSON.parse(event.data);
    
    if (data.status === "error") {
      source.close();
      const err = data.error || "Failed to retrieve status.";
      showError(err);
      setScanStatus("● ERROR", "var(--danger)");
      appendConsoleLog("error", err);
      hideLoader();
      if (btn) btn.disabled = false;
    } else if (data.status === "completed") {
      source.close();
      appendConsoleLog("success", `Security analysis complete. Final Rating Score: ${data.result.risk.score}/100.`);
      renderResults(data.result, scanId);
      loadHistory();
      setScanStatus("● READY", "");
      hideLoader();
      if (btn) btn.disabled = false;
    } else if (data.status === "failed") {
      source.close();
      const err = data.error || "Scan failed internally.";
      showError(err);
      setScanStatus("● ERROR", "var(--danger)");
      appendConsoleLog("error", err);
      hideLoader();
      if (btn) btn.disabled = false;
      loadHistory();
    } else {
      const progressMsg = data.progress || "SCANNING TARGET...";
      document.getElementById("loaderText").textContent = progressMsg;
      appendConsoleLog("info", progressMsg);
    }
  };

  source.onerror = function() {
    source.close();
    // Fallback to polling if SSE fails
    appendConsoleLog("info", "SSE link failed. Falling back to HTTP polling daemon...");
    pollScanStatus(scanId);
  };
}

async function pollScanStatus(scanId) {
  const btn = document.getElementById("scanBtn");
  const pollInterval = setInterval(async () => {
    try {
      const res = await fetch(`/api/scan/${scanId}/status`);
      const data = await res.json();

      if (!res.ok || !data.ok) {
        clearInterval(pollInterval);
        const err = data.error || "Failed to retrieve scan status.";
        showError(err);
        setScanStatus("● ERROR", "var(--danger)");
        appendConsoleLog("error", err);
        hideLoader();
        if (btn) btn.disabled = false;
        return;
      }

      if (data.status === "completed") {
        clearInterval(pollInterval);
        appendConsoleLog("success", `Security analysis complete. Final Rating Score: ${data.result.risk.score}/100.`);
        renderResults(data.result, scanId);
        loadHistory();
        setScanStatus("● READY", "");
        hideLoader();
        if (btn) btn.disabled = false;
      } else if (data.status === "failed") {
        clearInterval(pollInterval);
        const err = data.error || "Scan failed internally.";
        showError(err);
        setScanStatus("● ERROR", "var(--danger)");
        appendConsoleLog("error", err);
        hideLoader();
        if (btn) btn.disabled = false;
        loadHistory();
      } else {
        const progressMsg = data.progress || "INITIALIZING SCAN...";
        document.getElementById("loaderText").textContent = progressMsg;
        appendConsoleLog("info", progressMsg);
      }
    } catch {
      clearInterval(pollInterval);
      showError("Network error while checking status.");
      setScanStatus("● ERROR", "var(--danger)");
      appendConsoleLog("error", "Polling loop interrupted due to network error.");
      hideLoader();
      if (btn) btn.disabled = false;
    }
  }, 1500);
}

/* ── Export helpers ──────────────────────────────── */
function exportJSON() {
  if (_lastScanId) window.open(`/api/export/${_lastScanId}/json`, "_blank");
}
function exportPDF() {
  if (_lastScanId) window.open(`/api/export/${_lastScanId}/pdf`, "_blank");
}

/* ── Render full result ──────────────────────────── */
function renderResults(d, scanId = null) {
  const area = document.getElementById("resultsArea");
  if (area) {
    area.style.display = "grid"; // Use grid display for subgrid
    area.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  if (scanId) {
    _lastScanId = scanId;
    const expBtns = document.getElementById("exportBtns");
    if (expBtns) expBtns.style.display = "flex";
  } else {
    _lastScanId = null;
    setTimeout(() => {
      fetch("/api/history?limit=1")
        .then(r => r.json())
        .then(h => {
          if (h.items && h.items[0]) {
            _lastScanId = h.items[0].id;
            const expBtns = document.getElementById("exportBtns");
            if (expBtns) expBtns.style.display = "flex";
          }
        }).catch(() => {});
    }, 400);
  }

  const risk  = d.risk || {};
  const target = d.target || {};

  // Update target host banner
  const hostEl = document.getElementById("riskHost");
  if (hostEl) hostEl.textContent = target.hostname || "—";

  // Update risk level banner text and colors
  const lvlEl = document.getElementById("riskLevel");
  if (lvlEl) {
    lvlEl.textContent = risk.level || "—";
    lvlEl.className = "risk-level " + (risk.level || "LOW");
  }

  // Update risk score and gauge fill bar
  const score = risk.score !== undefined ? risk.score : 0;
  const scoreEl = document.getElementById("gaugeScore");
  if (scoreEl) scoreEl.textContent = `${score} / 100`;

  const fillEl = document.getElementById("gaugeFill");
  if (fillEl) {
    fillEl.style.width = `${score}%`;
    fillEl.className = "gauge-fill " + (risk.level || "LOW");
  }

  // Update security recommendations/hints list
  const hintsList = document.getElementById("hintsList");
  const hintsSection = document.getElementById("hintsSection");
  if (hintsList && hintsSection) {
    const hints = risk.hints || [];
    if (hints.length > 0) {
      hintsSection.style.display = "block";
      hintsList.innerHTML = hints.map(h => `<li>${esc(h)}</li>`).join("");
    } else {
      hintsSection.style.display = "none";
    }
  }
  
  renderIp(d.ip, d.http);
  renderTech(d.tech);
  renderHttp(d.http);
  renderPorts(d.ports);
  renderHeaders(d.headers);
  renderSubdomains(d.subdomains);
  renderDirs(d.directories);
  renderSsl(d.ssl);
  renderDns(d.dns);
  renderRobots(d.robots);
  renderWhois(d.whois);
  renderCve(d.cve);
  renderShodan(d.shodan);
  renderCookies(d.cookies);
  renderCors(d.cors);
}

/* ── Visibility helpers ──────────────────────────── */
const show = id => { const e = document.getElementById(id); if (e) e.style.display = ""; };
const hide = id => { const e = document.getElementById(id); if (e) e.style.display = "none"; };

/* ── KV row builder ──────────────────────────────── */
function kv(key, val, cls = "") {
  return `<div class="kv-row">
    <span class="kv-key">${esc(key)}</span>
    <span class="kv-val ${cls}">${esc(String(val ?? "—"))}</span>
  </div>`;
}

/* ── Individual panel renderers ──────────────────── */
function renderIp(ip, http) {
  show("cardIp");
  document.getElementById("ipContent").innerHTML = [
    kv("HOSTNAME",      ip?.hostname),
    kv("IP ADDRESS",    ip?.ip    || ip?.error || "—"),
    kv("HTTP STATUS",   http?.status_code),
    kv("RESPONSE TIME", http?.elapsed_ms ? http.elapsed_ms + " ms" : "—"),
    kv("FINAL URL",     http?.final_url),
  ].join("");
}

function renderTech(tech) {
  if (!tech || tech.enabled === false) { hide("cardTech"); return; }
  show("cardTech");
  let html = "";
  for (const [k, v] of Object.entries(tech.from_headers || {}))
    html += kv(k, v);
  if (tech.from_html?.length)
    html += kv("DETECTED LIBS", tech.from_html.join(", "));
  if (tech.notes?.length)
    html += tech.notes.map(n =>
      `<div class="kv-row"><span class="kv-key" style="color:var(--warn)">NOTE</span>
       <span class="kv-val warn">${esc(n)}</span></div>`
    ).join("");
  if (!html)
    html = '<p class="muted" style="padding:.2rem 0">No fingerprints detected.</p>';
  document.getElementById("techContent").innerHTML = html;
}

function renderHttp(http) {
  if (!http) { hide("cardHttp"); return; }
  show("cardHttp");
  const rh = http.response_headers || {};
  document.getElementById("httpContent").innerHTML = [
    kv("STATUS",       http.status_code),
    kv("SERVER",       rh["Server"]       || "—"),
    kv("X-POWERED-BY", rh["X-Powered-By"] || "—"),
    kv("CONTENT-TYPE", rh["Content-Type"] || "—"),
    kv("ELAPSED",      http.elapsed_ms ? http.elapsed_ms + " ms" : "—"),
    http.error ? kv("ERROR", http.error, "danger") : "",
  ].join("");
}

function renderPorts(ports) {
  if (!ports || ports.enabled === false || !Array.isArray(ports)) { hide("cardPorts"); return; }
  show("cardPorts");
  const open = ports.filter(p => p.state === "open").length;
  document.getElementById("portSummary").textContent = `${open} OPEN / ${ports.length} SCANNED`;
  document.getElementById("portsContent").innerHTML = ports.map(p =>
    `<div class="port-chip ${esc(p.state)}">
      <span><span class="port-num">${p.port}</span><span class="port-svc">${esc(p.service)}</span></span>
      <span class="port-state">${esc(p.state.toUpperCase())}</span>
    </div>`
  ).join("");
}

function renderHeaders(headers) {
  if (!headers || headers.enabled === false || !headers.details) { hide("cardHeaders"); return; }
  show("cardHeaders");
  document.getElementById("headerSummary").textContent =
    `${(headers.present || []).length} PRESENT / ${(headers.missing || []).length} MISSING`;
  document.getElementById("headersContent").innerHTML = (headers.details || []).map(h => {
    const ok    = h.present;
    const icon  = ok ? "✓" : "✗";
    const color = ok ? "var(--success)" : "var(--danger)";
    return `<div class="header-row">
      <span class="header-status" style="color:${color}">${icon}</span>
      <div>
        <div class="header-name">${esc(h.header)}</div>
        <div class="header-why">${esc(h.why)}</div>
        ${h.value ? `<div class="header-val">${esc(h.value)}</div>` : ""}
      </div>
    </div>`;
  }).join("");
}

function renderSubdomains(subs) {
  if (!subs || subs.enabled === false || !Array.isArray(subs)) { hide("cardSubdomains"); return; }
  show("cardSubdomains");
  document.getElementById("subSummary").textContent = `${subs.length} FOUND`;
  document.getElementById("subdomainsContent").innerHTML = subs.length
    ? subs.map(s =>
        `<div class="data-row">
          <span class="data-main">${esc(s.subdomain)}</span>
          <span class="data-sub">${esc(s.ip)}</span>
        </div>`
      ).join("")
    : '<p class="muted">No subdomains resolved from wordlist.</p>';
}

function renderDirs(dirs) {
  if (!dirs || dirs.enabled === false || !Array.isArray(dirs)) { hide("cardDirs"); return; }
  show("cardDirs");
  document.getElementById("dirSummary").textContent = `${dirs.length} FOUND`;
  document.getElementById("dirsContent").innerHTML = dirs.length
    ? dirs.map(d =>
        `<div class="data-row">
          <span class="data-main">${esc(d.path)}</span>
          <span class="status-pill s${d.status}">${d.status}</span>
        </div>`
      ).join("")
    : '<p class="muted">No paths discovered.</p>';
}

function renderSsl(ssl) {
  if (!ssl || ssl.enabled === false) { hide("cardSsl"); return; }
  show("cardSsl");

  if (ssl.error) {
    document.getElementById("sslContent").innerHTML = [
      kv("SSL/TLS STATUS", "FAILED/ERROR", "danger"),
      kv("ERROR MESSAGE", ssl.error)
    ].join("");
    return;
  }

  const expColor = ssl.expired ? "danger" : "green";
  const expText = ssl.expired ? "EXPIRED" : `${ssl.days_left} DAYS LEFT`;

  document.getElementById("sslContent").innerHTML = [
    kv("STATUS", ssl.expired ? "EXPIRED" : "VALID", expColor),
    kv("VALIDITY", expText),
    kv("PROTOCOL", ssl.version),
    kv("CIPHER", ssl.cipher),
    kv("SUBJECT CN", ssl.subject_cn),
    kv("ISSUER ORG", ssl.issuer_o),
  ].join("");
}

function renderDns(dns) {
  if (!dns || dns.enabled === false || !dns.ok) { hide("cardDns"); return; }
  show("cardDns");

  const mxCount = dns.mx ? dns.mx.length : 0;
  document.getElementById("dnsSummary").textContent = 
    `MX: ${mxCount} | SPF: ${dns.has_spf ? "FOUND" : "MISSING"} | DMARC: ${dns.has_dmarc ? "FOUND" : "MISSING"}`;

  let rows = [];

  // SPF row
  const spfColor = dns.has_spf ? "var(--success)" : "var(--danger)";
  const spfIcon = dns.has_spf ? "✓" : "✗";
  rows.push(`
    <div class="header-row">
      <span class="header-status" style="color:${spfColor}">${spfIcon}</span>
      <div>
        <div class="header-name">SPF (Sender Policy Framework)</div>
        <div class="header-why">Prevents unauthorized email servers from sending mail using your domain.</div>
        ${dns.spf ? `<div class="header-val" style="font-family:var(--font-mono)">${esc(dns.spf)}</div>` : ""}
      </div>
    </div>
  `);

  // DMARC row
  const dmarcColor = dns.has_dmarc ? "var(--success)" : "var(--danger)";
  const dmarcIcon = dns.has_dmarc ? "✓" : "✗";
  rows.push(`
    <div class="header-row">
      <span class="header-status" style="color:${dmarcColor}">${dmarcIcon}</span>
      <div>
        <div class="header-name">DMARC (Domain-based Message Authentication)</div>
        <div class="header-why">Specifies how receiving servers should handle emails that fail SPF/DKIM checks.</div>
        ${dns.dmarc ? `<div class="header-val" style="font-family:var(--font-mono)">${esc(dns.dmarc)}</div>` : ""}
      </div>
    </div>
  `);

  // MX records row
  if (dns.mx && dns.mx.length) {
    rows.push(`
      <div class="header-row">
        <span class="header-status" style="color:var(--success)">✓</span>
        <div>
          <div class="header-name">MX (Mail Exchange Records)</div>
          <div class="header-why">Lists servers responsible for receiving email messages.</div>
          <div class="header-val" style="font-family:var(--font-mono)">${dns.mx.map(m => esc(m)).join("<br>")}</div>
        </div>
      </div>
    `);
  } else {
    rows.push(`
      <div class="header-row">
        <span class="header-status" style="color:var(--warn)">✗</span>
        <div>
          <div class="header-name">MX (Mail Exchange Records)</div>
          <div class="header-why">No mail server records found. The domain may not be configured to receive mail.</div>
        </div>
      </div>
    `);
  }

  document.getElementById("dnsContent").innerHTML = rows.join("");
}

function renderRobots(robots) {
  if (!robots || robots.enabled === false) { hide("cardRobots"); return; }
  show("cardRobots");

  if (!robots.present) {
    document.getElementById("robotsSummary").textContent = "NOT FOUND (404)";
    document.getElementById("robotsContent").innerHTML = '<p class="muted" style="padding:.2rem 0">No robots.txt file discovered on target host root.</p>';
    return;
  }

  const disCount = robots.disallowed ? robots.disallowed.length : 0;
  const siteCount = robots.sitemaps ? robots.sitemaps.length : 0;
  document.getElementById("robotsSummary").textContent = `${disCount} DISALLOWED PATHS | ${siteCount} SITEMAPS`;

  let html = "";

  if (robots.sitemaps && robots.sitemaps.length) {
    html += '<div style="margin-bottom:.8rem; border-bottom:1px solid var(--border); padding-bottom:.5rem">';
    html += '<div style="color:var(--secondary); font-size:8pt; font-weight:bold; letter-spacing:1px; margin-bottom:.3rem">SITEMAPS</div>';
    html += robots.sitemaps.map(s => `
      <div class="data-row">
        <span class="data-main" style="font-size:8.5pt">${esc(s)}</span>
        <span class="status-pill s200">XML</span>
      </div>
    `).join("");
    html += '</div>';
  }

  html += '<div><div style="color:var(--secondary); font-size:8pt; font-weight:bold; letter-spacing:1px; margin-bottom:.3rem">DISALLOWED PATHS</div>';
  if (robots.disallowed && robots.disallowed.length) {
    html += robots.disallowed.map(d => `
      <div class="data-row">
        <span class="data-main" style="font-family:var(--font-mono); font-size:8.5pt">${esc(d)}</span>
        <span class="status-pill s403">BLOCKED</span>
      </div>
    `).join("");
  } else {
    html += '<p class="muted" style="padding:.2rem 0">No disallowed paths configured.</p>';
  }
  html += '</div>';

  document.getElementById("robotsContent").innerHTML = html;
}

function renderWhois(whois) {
  if (!whois || whois.enabled === false || !whois.ok) { hide("cardWhois"); return; }
  show("cardWhois");
  const expText = whois.days_until_expiry != null ? `${whois.expires} (${whois.days_until_expiry} days left)` : whois.expires || "—";
  document.getElementById("whoisContent").innerHTML = [
    kv("REGISTRAR", whois.registrar),
    kv("CREATED",   whois.created),
    kv("EXPIRES",   expText),
    kv("NAMESERVERS", whois.nameservers?.join(", ")),
    whois.status?.length ? kv("STATUS", whois.status.join(" | ")) : ""
  ].join("");
}

function renderCve(cve) {
  if (!cve || cve.enabled === false || !cve.findings || !cve.findings.length) { hide("cardCve"); return; }
  show("cardCve");
  let html = "";
  cve.findings.forEach(f => {
    html += `<div style="margin-bottom:0.75rem; border-bottom:1px solid var(--border); padding-bottom:0.5rem;">
      <div style="color:var(--text); font-weight:600; font-size:8.5pt; margin-bottom:0.3rem;">${esc(f.keyword)}</div>`;
    f.cves.forEach(c => {
      const sevClass = c.severity ? c.severity.toLowerCase() : "unknown";
      html += `<div class="cve-row" style="margin-bottom:0.4rem; padding:0.4rem; border-radius:6px; background:rgba(255,255,255,0.02); border:1px solid var(--border);">
        <div style="display:flex; justify-content:space-between; font-size:8pt; font-weight:bold; margin-bottom:0.25rem;">
          <a href="${c.url}" target="_blank" class="accent" style="text-decoration:underline;">${esc(c.id)}</a>
          <span class="status-pill s200 ${sevClass}" style="font-size:7pt; padding:0.05rem 0.35rem;">${esc(c.severity || "UNKNOWN")} ${c.score ? "(" + c.score + ")" : ""}</span>
        </div>
        <div style="font-size:7.5pt; color:var(--text-muted); line-height:1.3;">${esc(c.description)}</div>
      </div>`;
    });
    html += `</div>`;
  });
  document.getElementById("cveContent").innerHTML = html || '<p class="muted">No known CVEs found.</p>';
}

function renderShodan(shodan) {
  if (!shodan || shodan.enabled === false || !shodan.ok) { hide("cardShodan"); return; }
  show("cardShodan");
  let html = [
    kv("ORGANIZATION", shodan.org),
    kv("ISP",          shodan.isp),
    kv("LOCATION",     `${shodan.city || ""}, ${shodan.country || ""}`),
    kv("OPEN PORTS",   shodan.open_ports?.join(", "))
  ].join("");

  if (shodan.banners && shodan.banners.length) {
    html += `<div style="color:var(--secondary); font-size:8pt; font-weight:bold; letter-spacing:1px; margin:0.6rem 0 0.3rem 0;">SERVICE BANNERS</div>`;
    shodan.banners.forEach(b => {
      html += `<div style="font-family:var(--font-mono); font-size:7.5pt; color:var(--text-muted); background:rgba(0,0,0,0.2); padding:0.3rem; border-radius:4px; margin-bottom:0.25rem; word-break:break-all;">
        <strong>Port ${b.port}/${b.transport} (${b.service}):</strong> ${esc(b.banner)}
      </div>`;
    });
  }
  document.getElementById("shodanContent").innerHTML = html;
}

window.saveScanTags = async function(scanId) {
  const input = document.getElementById(`tags-input-${scanId}`);
  if (!input) return;
  const tags = input.value.trim();
  try {
    await fetch(`/api/scan/${scanId}/tags`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tags })
    });
    loadHistory();
  } catch {
    alert("Failed to save tags.");
  }
};

window.printReport = function() {
  if (_lastScanId) {
    window.open(`/report/${_lastScanId}`, "_blank");
  }
};

document.addEventListener("DOMContentLoaded", () => {
  fetch("/api/quota")
    .then(r => r.json())
    .then(d => {
      if (d.ok) {
        const el = document.getElementById("statLimit");
        if (el) el.textContent = d.limit;
      }
    }).catch(() => {});
});

function renderCookies(cookies) {
  if (!cookies || cookies.enabled === false) { hide("cardCookies"); return; }
  show("cardCookies");
  
  const total = cookies.total || 0;
  const insecure = cookies.insecure || 0;
  document.getElementById("cookieSummary").textContent = `${total} TOTAL / ${insecure} INSECURE`;
  
  if (cookies.error) {
    document.getElementById("cookiesContent").innerHTML = `<p class="muted" style="padding:.2rem 0">Error: ${esc(cookies.error)}</p>`;
    return;
  }
  
  if (!cookies.cookies || cookies.cookies.length === 0) {
    document.getElementById("cookiesContent").innerHTML = `<p class="muted" style="padding:.2rem 0">No cookies set by target host.</p>`;
    return;
  }
  
  document.getElementById("cookiesContent").innerHTML = cookies.cookies.map(c => {
    const isOk = !c.issues || c.issues.length === 0;
    const icon = isOk ? "✓" : "✗";
    const color = isOk ? "var(--success)" : "var(--danger)";
    return `<div class="header-row">
      <span class="header-status" style="color:${color}">${icon}</span>
      <div>
        <div class="header-name">${esc(c.name)}</div>
        <div class="header-why" style="font-family:var(--font-mono); font-size: 7.5pt; color: var(--text-muted);">Secure: ${c.secure ? 'TRUE' : 'FALSE'} | HttpOnly: ${c.http_only ? 'TRUE' : 'FALSE'} | SameSite: ${esc(c.samesite || 'None')}</div>
        ${c.issues && c.issues.length ? `<div class="header-val" style="color:var(--danger); font-size: 8pt; margin-top: 0.25rem;">${c.issues.map(iss => esc(iss)).join("<br>")}</div>` : ""}
      </div>
    </div>`;
  }).join("");
}

function renderCors(cors) {
  if (!cors || cors.enabled === false) { hide("cardCors"); return; }
  show("cardCors");
  
  if (cors.error) {
    document.getElementById("corsSummary").textContent = "ERROR";
    document.getElementById("corsContent").innerHTML = `<p class="muted">Error: ${esc(cors.error)}</p>`;
    return;
  }
  
  const mis = cors.misconfigured;
  const color = mis ? "var(--danger)" : "var(--success)";
  const summaryEl = document.getElementById("corsSummary");
  if (summaryEl) {
    summaryEl.textContent = mis ? `MISCONFIGURED (${cors.severity.toUpperCase()})` : "SECURE";
    summaryEl.style.color = color;
  }
  
  let html = [
    kv("ALLOW ORIGIN", cors.allow_origin || "None/Not set"),
    kv("ALLOW CREDENTIALS", cors.allow_credentials ? "TRUE" : "FALSE"),
    kv("SEVERITY", cors.severity ? cors.severity.toUpperCase() : "NONE", cors.severity === "none" ? "green" : cors.severity === "low" ? "warn" : "danger"),
  ].join("");
  
  if (cors.issues && cors.issues.length) {
    html += `<div style="color:var(--secondary); font-size:8pt; font-weight:bold; letter-spacing:1px; margin:0.6rem 0 0.3rem 0;">MISCONFIGURATION DETAILS</div>`;
    cors.issues.forEach(issue => {
      html += `<div style="font-family:var(--font-mono); font-size:7.5pt; color:var(--danger); background:rgba(255, 56, 96, 0.05); padding:0.4rem; border-radius:4px; margin-bottom:0.25rem; border: 1px dashed rgba(255, 56, 96, 0.2);">
        ${esc(issue)}
      </div>`;
    });
  } else {
    html += `<div style="color:var(--success); font-size:8pt; font-weight:bold; letter-spacing:1px; margin-top:0.6rem;">✓ No CORS vulnerabilities detected. Policy restricts unauthorized origins.</div>`;
  }
  
  document.getElementById("corsContent").innerHTML = html;
}


