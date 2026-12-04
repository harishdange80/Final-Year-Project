// L1 SOC Dashboard Controller Logic

// Global state
let allAlerts = [];
let filteredAlerts = [];
let currentFilter = 'all'; // 'all', 'new', 'in_progress', 'closed'
let selectedAlertId = null;

// Chart.js instances
let attackTypeChart = null;
let topIpsChart = null;
let severityChart = null;

document.addEventListener('DOMContentLoaded', () => {
  fetchAlerts();
  
  // Setup drag-and-drop effects on upload zone
  const uploadZone = document.querySelector('.upload-zone');
  if (uploadZone) {
    ['dragenter', 'dragover'].forEach(eventName => {
      uploadZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        uploadZone.style.borderColor = 'var(--secondary)';
        uploadZone.style.background = 'rgba(6, 182, 212, 0.1)';
      }, false);
    });

    ['dragleave', 'drop'].forEach(eventName => {
      uploadZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        uploadZone.style.borderColor = 'var(--border)';
        uploadZone.style.background = 'rgba(15, 23, 42, 0.4)';
      }, false);
    });

    uploadZone.addEventListener('drop', (e) => {
      const dt = e.dataTransfer;
      const files = dt.files;
      if (files.length > 0) {
        handleFileInjest(files[0]);
      }
    }, false);
  }
});

// Fetch all alerts from database
async function fetchAlerts() {
  setIngestStatus('Analyzing...', 'var(--secondary)');
  try {
    const res = await fetch('/api/soc/alerts');
    const data = await res.json();
    if (data.success) {
      allAlerts = data.alerts;
      applyFilter();
      updateStats();
      renderCharts();
      updateMitreMatrix(allAlerts);
      setIngestStatus('● Ready', 'var(--success)');
    } else {
      showError(data.error || 'Failed to fetch alerts');
      setIngestStatus('● Error', 'var(--danger)');
    }
  } catch (err) {
    showError(err.message || 'Network error');
    setIngestStatus('● Error', 'var(--danger)');
  }
}

// Set loading/status indicators
function setIngestStatus(text, color) {
  const statusEl = document.getElementById('ingestStatus');
  if (statusEl) {
    statusEl.textContent = text;
    statusEl.style.color = color;
  }
}

// Generate statistics summaries
function updateStats() {
  document.getElementById('statTotalAlerts').textContent = allAlerts.length;
  
  const newCount = allAlerts.filter(a => a.status === 'new').length;
  document.getElementById('statNewAlerts').textContent = newCount;
  
  const criticalCount = allAlerts.filter(a => a.severity === 'high' || a.severity === 'critical').length;
  document.getElementById('statCriticalAlerts').textContent = criticalCount;
}

// Apply chosen tab filter to alerts table
function filterAlerts(filterType) {
  currentFilter = filterType;
  
  // Toggle tab buttons
  document.querySelectorAll('.dash-tabs button').forEach(btn => {
    btn.classList.remove('active');
  });
  
  const activeBtn = document.getElementById(`filter-${filterType === 'in_progress' ? 'triaged' : filterType}`);
  if (activeBtn) activeBtn.classList.add('active');
  
  applyFilter();
}

function applyFilter() {
  if (currentFilter === 'all') {
    filteredAlerts = allAlerts;
  } else if (currentFilter === 'new') {
    filteredAlerts = allAlerts.filter(a => a.status === 'new');
  } else if (currentFilter === 'in_progress') {
    filteredAlerts = allAlerts.filter(a => a.status === 'in_progress');
  } else if (currentFilter === 'closed') {
    filteredAlerts = allAlerts.filter(a => a.status === 'resolved' || a.status === 'false_positive' || a.status === 'escalated');
  }
  
  renderAlertsTable();
}

// Build table rows
function renderAlertsTable() {
  const tbody = document.getElementById('alertsTableBody');
  tbody.innerHTML = '';
  
  if (filteredAlerts.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6">
          <div class="empty-state">
            <div class="empty-state-icon">🛡</div>
            <p>No alerts in this category.</p>
          </div>
        </td>
      </tr>
    `;
    return;
  }
  
  filteredAlerts.forEach(alert => {
    const tr = document.createElement('tr');
    tr.className = `alert-row ${selectedAlertId === alert.id ? 'active' : ''}`;
    tr.setAttribute('onclick', `selectAlert(${alert.id})`);
    
    // Format timestamp nicely
    let formattedTime = alert.created_at;
    if (formattedTime.includes('T')) {
      formattedTime = formattedTime.split('T')[1].substring(0, 8); // just get HH:MM:SS
    }

    tr.innerHTML = `
      <td style="padding: 0.75rem 1rem; font-family: var(--font-mono); font-size: 0.8rem; color: var(--text-dark);">#${alert.id}</td>
      <td style="padding: 0.75rem 1rem; font-family: var(--font-mono); font-size: 0.8rem; white-space: nowrap;">${formattedTime}</td>
      <td style="padding: 0.75rem 1rem; font-family: var(--font-mono); font-weight: 500;">${alert.source_ip}</td>
      <td style="padding: 0.75rem 1rem; font-weight: 600; font-size: 0.85rem;">${alert.attack_type}</td>
      <td style="padding: 0.75rem 1rem;"><span class="severity-badge ${alert.severity}">${alert.severity}</span></td>
      <td style="padding: 0.75rem 1rem;"><span class="status-badge ${alert.status}">${formatStatusLabel(alert.status)}</span></td>
    `;
    tbody.appendChild(tr);
  });
}

function formatStatusLabel(status) {
  if (status === 'in_progress') return 'triaged';
  return status;
}

// Select an alert to view in details panel
function selectAlert(id) {
  selectedAlertId = id;
  
  // Highlight active row
  document.querySelectorAll('.alert-row').forEach(row => {
    row.classList.remove('active');
  });
  
  // Find current row and set active class
  // Refresh table UI
  renderAlertsTable();
  
  const alert = allAlerts.find(a => a.id === id);
  if (!alert) return;
  
  // Show details panel
  document.getElementById('noSelectedAlert').style.display = 'none';
  const contentEl = document.getElementById('alertDetailsContent');
  contentEl.style.display = 'flex';
  
  // Populate details
  document.getElementById('detailIp').textContent = alert.source_ip;
  document.getElementById('detailTime').textContent = alert.created_at;
  document.getElementById('detailLog').textContent = alert.log_message;
  
  const severityEl = document.getElementById('detailSeverity');
  severityEl.innerHTML = `<span class="severity-badge ${alert.severity}">${alert.severity}</span>`;
  
  document.getElementById('detailMitre').textContent = alert.mitre_technique;
  
  const statusPill = document.getElementById('detailStatusPill');
  statusPill.textContent = formatStatusLabel(alert.status);
  statusPill.className = `status-badge ${alert.status}`;
  statusPill.style.display = 'inline-flex';
  
  // Reset AI summary panel
  const playbookBox = document.getElementById('playbookResponse');
  if (alert.notes) {
    playbookBox.innerHTML = formatMarkdown(alert.notes);
  } else {
    playbookBox.innerHTML = `
      <p class="muted" style="font-size: 0.8rem; text-align: center; padding-top: 1.5rem;">
        Click 'Ask AI Security Copilot' to generate incident response instructions.
      </p>
    `;
  }
}

// Update alert status (Triage Actions)
async function updateAlertStatus(newStatus) {
  if (!selectedAlertId) return;
  
  try {
    const res = await fetch(`/api/soc/alerts/${selectedAlertId}/status`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ status: newStatus })
    });
    
    const data = await res.json();
    if (data.success) {
      // Update local state
      const alert = allAlerts.find(a => a.id === selectedAlertId);
      if (alert) {
        alert.status = newStatus;
      }
      
      // Refresh UI details
      const statusPill = document.getElementById('detailStatusPill');
      statusPill.textContent = formatStatusLabel(newStatus);
      statusPill.className = `status-badge ${newStatus}`;
      
      applyFilter();
      updateStats();
      renderCharts();
    } else {
      showError(data.error || 'Failed to update alert status');
    }
  } catch (err) {
    showError('Network error trying to triage alert');
  }
}

// Request AI incident triage playbook
async function askAiTriage() {
  if (!selectedAlertId) return;
  
  const playbookBox = document.getElementById('playbookResponse');
  playbookBox.classList.add('loading');
  
  try {
    const res = await fetch(`/api/soc/alerts/${selectedAlertId}/summarize`, {
      method: 'POST'
    });
    
    const data = await res.json();
    playbookBox.classList.remove('loading');
    
    if (data.success) {
      // Save notes in local state
      const alert = allAlerts.find(a => a.id === selectedAlertId);
      if (alert) {
        alert.notes = data.summary;
      }
      
      // Render text
      typewriterEffect(playbookBox, data.summary);
    } else {
      playbookBox.innerHTML = `<p style="color: var(--danger); font-size: 0.85rem;">Error: ${data.error || 'Failed to query AI helper'}</p>`;
    }
  } catch (err) {
    playbookBox.classList.remove('loading');
    playbookBox.innerHTML = `<p style="color: var(--danger); font-size: 0.85rem;">Failed to connect to backend server.</p>`;
  }
}

// Typewriter formatting effect
function typewriterEffect(element, rawText) {
  element.innerHTML = '';
  const formattedHtml = formatMarkdown(rawText);
  
  // Since HTML contains tags, doing simple char-by-char slicing breaks tags.
  // We can write it directly but add a smooth fade-in class for neat aesthetics.
  element.innerHTML = `<div class="ai-rendered-content" style="opacity:0; transition: opacity 0.5s ease;">${formattedHtml}</div>`;
  setTimeout(() => {
    const child = element.querySelector('.ai-rendered-content');
    if (child) child.style.opacity = '1';
  }, 50);
}

// Simple Markdown parser to match cyber-punk styling
function formatMarkdown(text) {
  let output = text;
  
  // Code Blocks
  output = output.replace(/```(python|bash|nginx|shell)?([\s\S]*?)```/g, '<pre class="raw-log-container" style="color:var(--secondary)">$2</pre>');
  
  // Headers
  output = output.replace(/### (.*?)\n/g, '<h4 style="color:var(--secondary); margin-top:0.75rem; margin-bottom:0.25rem; font-family:var(--font-display); font-weight:600;">$1</h4>');
  
  // Lists
  output = output.replace(/^\s*\*\s+(.*?)$/gm, '<li style="margin-left:1.25rem; margin-bottom:0.25rem; font-size:0.82rem; list-style:disc;">$1</li>');
  output = output.replace(/^\s*\d+\.\s+(.*?)$/gm, '<li style="margin-left:1.25rem; margin-bottom:0.25rem; font-size:0.82rem; list-style:decimal;">$1</li>');
  
  // Bold
  output = output.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
  
  // Inline Code
  output = output.replace(/`(.*?)`/g, '<code style="font-family:var(--font-mono); background:#141b2e; border:1px solid var(--border); padding:0.1rem 0.3rem; border-radius:3px; font-size:0.8rem; color:#f43f5e;">$1</code>');
  
  // Replace newlines outside pre-formatted boxes
  output = output.replace(/\n/g, '<br>');
  
  return output;
}

// Handle file ingestion
function handleLogUpload(event) {
  const file = event.target.files[0];
  if (file) {
    handleFileInjest(file);
  }
}

async function handleFileInjest(file) {
  const formData = new FormData();
  formData.append('file', file);
  
  setIngestStatus('Parsing File...', 'var(--secondary)');
  
  try {
    const res = await fetch('/api/soc/alerts/upload', {
      method: 'POST',
      body: formData
    });
    
    const data = await res.json();
    if (data.success) {
      showNotice(`Successfully parsed logs! Found ${data.alerts_found} threat incidents.`);
      fetchAlerts();
    } else {
      showError(data.error || 'Failed to ingest log file');
      setIngestStatus('● Error', 'var(--danger)');
    }
  } catch (err) {
    showError('Network error uploading logs');
    setIngestStatus('● Error', 'var(--danger)');
  }
}

// Generate mock data stream
async function generateMockStream() {
  setIngestStatus('Simulating...', 'var(--secondary)');
  try {
    const res = await fetch('/api/soc/alerts/mock', {
      method: 'POST'
    });
    const data = await res.json();
    if (data.success) {
      showNotice(`Mock attacks ingested! Generated ${data.alerts_found} triage events.`);
      fetchAlerts();
    } else {
      showError(data.error || 'Failed to create mock alerts');
    }
  } catch (err) {
    showError('Network error generating mock data');
  }
}

// Clear all alerts in DB
async function clearQueue() {
  if (!confirm('Are you sure you want to clear the entire SOC Alert Database?')) return;
  
  try {
    const res = await fetch('/api/soc/alerts/clear', {
      method: 'POST'
    });
    const data = await res.json();
    if (data.success) {
      showNotice('Alert Database cleared.');
      selectedAlertId = null;
      document.getElementById('noSelectedAlert').style.display = 'flex';
      document.getElementById('alertDetailsContent').style.display = 'none';
      fetchAlerts();
    } else {
      showError(data.error || 'Failed to clear queue');
    }
  } catch (err) {
    showError('Failed to clear database');
  }
}

// Helper notices
function showError(msg) {
  alert(`ERROR: ${msg}`);
}

function showNotice(msg) {
  // Simple check for general loader alert or standard notifications
  console.log(`SecureXon SOC: ${msg}`);
  alert(`SYSTEM NOTICE: ${msg}`);
}

// Analytics Chart.js rendering
function renderCharts() {
  if (allAlerts.length === 0) {
    // If empty, clear charts or destroy them
    destroyCharts();
    return;
  }

  // 1. Attack type breakdown
  const attackTypes = {};
  // 2. Top threat IPs
  const ips = {};
  // 3. Severity breakdown
  const severities = { low: 0, medium: 0, high: 0, critical: 0 };

  allAlerts.forEach(a => {
    attackTypes[a.attack_type] = (attackTypes[a.attack_type] || 0) + 1;
    ips[a.source_ip] = (ips[a.source_ip] || 0) + 1;
    severities[a.severity] = (severities[a.severity] || 0) + 1;
  });

  const attackLabels = Object.keys(attackTypes);
  const attackData = Object.values(attackTypes);
  
  // Sort IPs to get top 5
  const topIpsSorted = Object.entries(ips)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);
  const ipLabels = topIpsSorted.map(item => item[0]);
  const ipData = topIpsSorted.map(item => item[1]);

  const severityLabels = ['Low', 'Medium', 'High', 'Critical'];
  const severityData = [
    severities.low,
    severities.medium,
    severities.high,
    severities.critical
  ];

  // Neon theme colors matching css variables
  const primaryColor = '#4f46e5';
  const secondaryColor = '#06b6d4';
  const successColor = '#10b981';
  const warnColor = '#f59e0b';
  const dangerColor = '#ef4444';
  const gridColor = '#1e293b';
  const textColor = '#94a3b8';

  // Destroy previous instances to avoid overlay rendering issues
  destroyCharts();

  // Draw Attack Type Doughnut
  const ctx1 = document.getElementById('attackTypeChart');
  if (ctx1) {
    attackTypeChart = new Chart(ctx1, {
      type: 'doughnut',
      data: {
        labels: attackLabels,
        datasets: [{
          data: attackData,
          backgroundColor: [primaryColor, secondaryColor, '#818cf8', '#22d3ee', '#a78bfa'],
          borderWidth: 1,
          borderColor: '#0f172a'
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'right',
            labels: { color: textColor, font: { size: 10, family: 'Inter' } }
          }
        }
      }
    });
  }

  // Draw Top IPs Bar
  const ctx2 = document.getElementById('topIpsChart');
  if (ctx2) {
    topIpsChart = new Chart(ctx2, {
      type: 'bar',
      data: {
        labels: ipLabels,
        datasets: [{
          label: 'Alerts Count',
          data: ipData,
          backgroundColor: secondaryColor,
          borderColor: secondaryColor,
          borderWidth: 1,
          borderRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false }
        },
        scales: {
          x: {
            grid: { color: gridColor },
            ticks: { color: textColor, font: { size: 9, family: 'JetBrains Mono' } }
          },
          y: {
            grid: { color: gridColor },
            ticks: { color: textColor, font: { size: 9 }, stepSize: 1 }
          }
        }
      }
    });
  }

  // Draw Severity breakdown Pie
  const ctx3 = document.getElementById('severityChart');
  if (ctx3) {
    severityChart = new Chart(ctx3, {
      type: 'pie',
      data: {
        labels: severityLabels,
        datasets: [{
          data: severityData,
          backgroundColor: [secondaryColor, warnColor, dangerColor, '#7f1d1d'],
          borderWidth: 1,
          borderColor: '#0f172a'
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'right',
            labels: { color: textColor, font: { size: 10, family: 'Inter' } }
          }
        }
      }
    });
  }
}

function destroyCharts() {
  if (attackTypeChart) {
    attackTypeChart.destroy();
    attackTypeChart = null;
  }
  if (topIpsChart) {
    topIpsChart.destroy();
    topIpsChart = null;
  }
  if (severityChart) {
    severityChart.destroy();
    severityChart = null;
  }
}

/* ── SOC Detection Rules Panel ────────────────────── */
window.switchSocPanel = function(panel) {
  const tabIngest = document.getElementById("socTabIngest");
  const tabRules = document.getElementById("socTabRules");
  const viewIngest = document.getElementById("socIngestView");
  const viewRules = document.getElementById("socRulesView");
  
  if (panel === "rules") {
    if (tabIngest) tabIngest.classList.remove("active");
    if (tabRules) tabRules.classList.add("active");
    if (viewIngest) viewIngest.style.display = "none";
    if (viewRules) viewRules.style.display = "block";
    loadSocRules();
  } else {
    if (tabIngest) tabIngest.classList.add("active");
    if (tabRules) tabRules.classList.remove("active");
    if (viewIngest) viewIngest.style.display = "block";
    if (viewRules) viewRules.style.display = "none";
  }
};

window.loadSocRules = async function() {
  const listEl = document.getElementById("socRulesList");
  if (!listEl) return;
  listEl.innerHTML = '<p class="muted" style="padding: 1rem 0;">Loading rules...</p>';
  try {
    const res = await fetch("/api/soc/rules");
    const d = await res.json();
    if (d.success && d.rules.length) {
      listEl.innerHTML = d.rules.map(r => `
        <div style="display:flex;align-items:center;justify-content:space-between;padding:0.6rem 0;border-bottom:1px solid var(--border);">
          <div style="flex:1;padding-right:1rem;">
            <div style="font-weight:600;color:var(--text);font-size:0.85rem;display:flex;align-items:center;gap:0.4rem;">
              ${esc(r.name)}
              <span class="status-pill s200" style="font-size:7pt;padding:0.05rem 0.35rem;background:rgba(139,92,246,0.1);color:var(--primary);">${esc(r.severity.toUpperCase())}</span>
            </div>
            <div style="font-family:var(--font-mono);font-size:0.75rem;color:var(--text-muted);margin-top:0.15rem;">/ ${esc(r.pattern)} /i</div>
            <div style="font-size:0.75rem;color:var(--text-dark);margin-top:0.1rem;">Vector: ${esc(r.attack_type)} | MITRE: ${esc(r.mitre_technique)}</div>
          </div>
          <div style="display:flex;align-items:center;gap:0.75rem;">
            <label class="check-label" style="margin:0;cursor:pointer;display:flex;align-items:center;gap:0.25rem;">
              <input type="checkbox" class="check-box" ${r.enabled ? "checked" : ""} onchange="toggleSocRule(${r.id}, this.checked)"/>
              <span style="font-size:0.75rem;">Enabled</span>
            </label>
            <button onclick="deleteSocRule(${r.id})" style="background:none;border:none;color:var(--danger);cursor:pointer;font-size:0.9rem;" title="Delete Rule">✖</button>
          </div>
        </div>
      `).join("");
    } else {
      listEl.innerHTML = '<p class="muted" style="padding: 1rem 0;">No custom rules configured. Define one below.</p>';
    }
  } catch {
    listEl.innerHTML = '<p class="muted" style="padding: 1rem 0;color:var(--danger)">Failed to load rules.</p>';
  }
};

window.addSocRule = async function() {
  const name = document.getElementById("ruleName").value.trim();
  const pattern = document.getElementById("rulePattern").value.trim();
  const attack = document.getElementById("ruleAttack").value;
  const severity = document.getElementById("ruleSeverity").value;
  
  if (!name || !pattern) {
    alert("Rule name and regex pattern are required.");
    return;
  }
  
  try {
    const res = await fetch("/api/soc/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        pattern,
        attack_type: attack,
        severity
      })
    });
    const d = await res.json();
    if (d.success) {
      document.getElementById("ruleName").value = "";
      document.getElementById("rulePattern").value = "";
      loadSocRules();
    } else {
      alert("Error: " + (d.error || "Failed to create rule."));
    }
  } catch (err) {
    alert("Network error.");
  }
};

window.deleteSocRule = async function(id) {
  if (!confirm("Are you sure you want to delete this custom rule?")) return;
  try {
    const res = await fetch(`/api/soc/rules/${id}`, { method: "DELETE" });
    const d = await res.json();
    if (d.success) loadSocRules();
  } catch {
    alert("Network error.");
  }
};

window.toggleSocRule = async function(id, enabled) {
  try {
    await fetch(`/api/soc/rules/${id}/toggle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled })
    });
  } catch {
    alert("Network error updating rule status.");
  }
};

function updateMitreMatrix(alerts) {
  // 1. Clear all active highlights and badges
  document.querySelectorAll('.mitre-cell').forEach(cell => {
    cell.style.background = 'rgba(255, 255, 255, 0.02)';
    cell.style.borderColor = 'var(--border)';
    cell.style.boxShadow = 'none';
    const badge = cell.querySelector('.mitre-badge');
    if (badge) badge.remove();
  });
  
  // 2. Count active alerts per technique ID
  const activeAlerts = alerts.filter(a => a.status === 'new' || a.status === 'in_progress');
  const counts = {};
  
  activeAlerts.forEach(a => {
    const tech = a.mitre_technique || '';
    const match = tech.match(/T\d{4}/); // match T1190, T1505, etc.
    if (match) {
      const techId = match[0];
      counts[techId] = (counts[techId] || 0) + 1;
    }
  });
  
  // 3. Highlight the matching cells
  for (const [techId, count] of Object.entries(counts)) {
    const cell = document.getElementById('mitre-' + techId);
    if (cell) {
      cell.style.background = 'rgba(239, 68, 68, 0.15)';
      cell.style.borderColor = 'rgba(239, 68, 68, 0.6)';
      cell.style.boxShadow = '0 0 10px rgba(239, 68, 68, 0.3)';
      
      // Add a neon threat indicator badge
      const badge = document.createElement('span');
      badge.className = 'mitre-badge';
      badge.style.alignSelf = 'flex-end';
      badge.style.background = '#ef4444';
      badge.style.color = '#fff';
      badge.style.fontSize = '7.5pt';
      badge.style.fontWeight = 'bold';
      badge.style.padding = '0.05rem 0.35rem';
      badge.style.borderRadius = '4px';
      badge.style.marginTop = '0.25rem';
      badge.style.boxShadow = '0 0 6px #ef4444';
      badge.textContent = `${count} Active`;
      cell.appendChild(badge);
    }
  }
}

