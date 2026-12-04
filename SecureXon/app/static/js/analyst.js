/**
 * analyst.js — Script for the dedicated SOC Analyst Hub page.
 */

"use strict";

let activeAsset = null;
let activeScanId = null;

// Escaping HTML utility
function esc(str) {
  if (str == null) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Simple Markdown Formatter for Analyst responses
function formatMarkdown(text) {
  if (!text) return "";
  let html = esc(text);
  
  // Unescape code block contents & format code blocks
  html = html.replace(/```(\w*)\n([\s\S]*?)```/g, function(match, lang, code) {
    // Re-unescape basic tags inside code blocks for rendering
    let cleanCode = code
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'");
    return `<pre><code class="language-${lang}">${cleanCode}</code></pre>`;
  });
  
  // Format inline code
  html = html.replace(/`([^`]+)`/g, function(match, code) {
    let cleanCode = code
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">");
    return `<code>${cleanCode}</code>`;
  });
  
  // Format bold
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  
  // Format headings
  html = html.replace(/^### (.*)$/gm, '<h3>$1</h3>');
  html = html.replace(/^#### (.*)$/gm, '<h4>$1</h4>');
  
  // Format bullet points
  html = html.replace(/^• (.*)$/gm, '• $1');
  
  // Format blockquotes
  html = html.replace(/^&gt; (.*)$/gm, '<blockquote>$1</blockquote>');
  
  // Wrap paragraphs
  let lines = html.split('\n');
  html = lines.map(line => {
    let t = line.trim();
    if (!t) return "";
    if (t.startsWith('<pre>') || t.startsWith('</pre>') || t.startsWith('<h3>') || t.startsWith('<h4>') || t.startsWith('<blockquote>') || t.startsWith('•')) {
      return line;
    }
    return `<p>${line}</p>`;
  }).join('');
  
  return html;
}

// Load scanned assets on document load
async function loadAssets() {
  const el = document.getElementById("assetList");
  if (!el) return;
  
  try {
    const res = await fetch("/api/analyst/assets");
    const data = await res.json();
    
    if (!res.ok || !data.ok) {
      el.innerHTML = '<p class="muted" style="padding:1rem 0;">Failed to load assets.</p>';
      return;
    }
    
    const assets = data.assets || [];
    if (assets.length === 0) {
      el.innerHTML = `
        <div style="text-align:center; padding:1.5rem 0.5rem; color:var(--text-muted);">
          <p style="font-size:0.8rem; margin-bottom:0.75rem;">No scanned assets found in your database history.</p>
          <a href="/dashboard" class="refresh-btn" style="display:inline-block; text-decoration:none; padding:0.4rem 0.8rem;">Go to Scan Console</a>
        </div>`;
      return;
    }
    
    el.innerHTML = assets.map(asset => {
      const d = new Date(asset.last_scanned);
      const timeStr = isNaN(d) ? asset.last_scanned : d.toLocaleDateString();
      return `
        <div class="asset-item" onclick="selectAsset(this, '${esc(asset.hostname)}', ${asset.scan_id}, '${esc(asset.risk_level)}')">
          <div class="asset-info">
            <span class="asset-name">${esc(asset.hostname)}</span>
            <span class="asset-meta">${esc(timeStr)}</span>
          </div>
          <div class="asset-status">
            <span class="asset-risk-dot ${esc(asset.risk_level)}" title="Risk: ${esc(asset.risk_level)}"></span>
          </div>
        </div>`;
    }).join("");
    
  } catch (err) {
    el.innerHTML = '<p class="muted" style="padding:1rem 0;">Error connecting to API.</p>';
  }
}

// Select an active asset
function selectAsset(el, hostname, scanId, riskLevel) {
  // Clear active styling on list items
  document.querySelectorAll(".asset-item").forEach(item => item.classList.remove("active"));
  el.classList.add("active");
  
  activeAsset = hostname;
  activeScanId = scanId;
  
  // Update header details
  const header = document.getElementById("activeAssetHeader");
  header.textContent = hostname;
  
  const riskPill = document.getElementById("activeAssetRisk");
  riskPill.textContent = riskLevel;
  riskPill.className = `status-pill ${riskLevel}`;
  riskPill.style.display = "";
  
  // Enable form inputs
  document.getElementById("chatInputField").disabled = false;
  document.getElementById("chatInputField").placeholder = `Ask about ${hostname}...`;
  document.getElementById("chatSendBtn").disabled = false;
  document.getElementById("suggestionChipsWrapper").style.display = "";
  
  // Clear chat logs
  const messages = document.getElementById("chatMessages");
  messages.innerHTML = `
    <div class="chat-message analyst">
      <p>Consulting database logs for <strong>${esc(hostname)}</strong>... Generating executive posture briefing.</p>
    </div>`;
    
  // Trigger initial briefing
  askQuestion("briefing");
}

// Ask predefined questions/shortcuts
function askQuestion(text) {
  const input = document.getElementById("chatInputField");
  input.value = text;
  sendChatMessage();
}

// Send chat message
async function sendChatMessage() {
  const input = document.getElementById("chatInputField");
  const text = input.value.trim();
  if (!text || !activeAsset) return;
  
  input.value = "";
  
  // Append user message
  const messages = document.getElementById("chatMessages");
  const userMsg = document.createElement("div");
  userMsg.className = "chat-message user";
  userMsg.innerHTML = `<p>${esc(text)}</p>`;
  messages.appendChild(userMsg);
  
  // Add temporary typing indicator
  const typing = document.createElement("div");
  typing.className = "chat-message analyst typing";
  typing.innerHTML = `<p>Analyst is parsing logs<span class="dot">.</span><span class="dot">.</span><span class="dot">.</span></p>`;
  messages.appendChild(typing);
  messages.scrollTop = messages.scrollHeight;
  
  try {
    const res = await fetch("/api/analyst/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: activeScanId, hostname: activeAsset, message: text })
    });
    
    const data = await res.json();
    messages.removeChild(typing);
    
    const reply = document.createElement("div");
    reply.className = "chat-message analyst";
    
    if (res.ok && data.ok) {
      reply.innerHTML = formatMarkdown(data.response);
    } else {
      reply.innerHTML = `<p style="color:var(--danger)">⚠ Error: ${esc(data.error || "Could not retrieve response.")}</p>`;
    }
    
    messages.appendChild(reply);
    messages.scrollTop = messages.scrollHeight;
    
  } catch (err) {
    messages.removeChild(typing);
    const reply = document.createElement("div");
    reply.className = "chat-message analyst";
    reply.innerHTML = `<p style="color:var(--danger)">⚠ Connection error. Ensure Flask is running.</p>`;
    messages.appendChild(reply);
    messages.scrollTop = messages.scrollHeight;
  }
}

// Enter triggers chat send
document.getElementById("chatInputField")?.addEventListener("keydown", e => {
  if (e.key === "Enter") sendChatMessage();
});

// Load assets on DOM Content loaded
document.addEventListener("DOMContentLoaded", () => {
  loadAssets();
});

// Tool Details Mapping
const toolDetailsData = {
  ip_details: {
    title: "IP & Domain Details",
    desc: "Audits target hostname to retrieve geolocation mapping, hosting provider (ISP), Autonomous System Number (ASN), and reputation.",
    mechanism: "Resolves the target domain name to IP addresses using DNS resolvers, then queries active IP intelligence and GeoIP databases to gather ASN and location metadata.",
    impact: "Understanding the infrastructure footprint helps determine if target assets are fronted by CDNs/WAFs (like Cloudflare, Akamai) or hosted on public clouds (AWS, GCP). This ensures security boundaries and routing pathways are properly documented.",
    command: "host target.com\nwhois <target_ip>",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <defs>
        <radialGradient id="glow-ip" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="var(--secondary)" stop-opacity="0.3"/>
          <stop offset="100%" stop-color="var(--secondary)" stop-opacity="0"/>
        </radialGradient>
      </defs>
      <!-- World outline mockup -->
      <circle cx="200" cy="100" r="70" fill="url(#glow-ip)" stroke="var(--secondary)" stroke-width="1.5" stroke-dasharray="4 4" />
      <circle cx="200" cy="100" r="45" fill="none" stroke="var(--secondary)" stroke-width="1" />
      <!-- Scanning line -->
      <line x1="200" y1="100" x2="260" y2="60" stroke="var(--secondary)" stroke-width="2">
        <animateTransform attributeName="transform" type="rotate" from="0 200 100" to="360 200 100" dur="5s" repeatCount="indefinite"/>
      </line>
      <!-- Target Marker -->
      <g transform="translate(240, 70)">
        <circle cx="0" cy="0" r="6" fill="var(--secondary)">
          <animate attributeName="r" values="4;9;4" dur="2s" repeatCount="indefinite" />
          <animate attributeName="opacity" values="1;0.3;1" dur="2s" repeatCount="indefinite" />
        </circle>
        <circle cx="0" cy="0" r="2" fill="#fff" />
      </g>
      <!-- Text details -->
      <text x="200" y="185" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10">Resolving Geolocational IP & ASN Data...</text>
    </svg>`
  },
  port_scan: {
    title: "Port Scan",
    desc: "Performs high-speed threaded TCP port scanning to check which network ports are open on the target host and running services.",
    mechanism: "Launches concurrent TCP three-way handshake attempts (specifically SYN packets) to check if a port responds with a SYN-ACK (open) or RST (closed/filtered).",
    impact: "Open ports represent direct doors to internal applications. Auditing them detects unauthorized, legacy, or vulnerable services (like SSH, MySQL, Redis) that must be shut down or firewalled.",
    command: "nmap -sV -p 21,22,25,80,443,3306,8080 <target>",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <g transform="translate(40, 30)">
        <!-- Grid of ports -->
        <rect x="10" y="5" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--success)" stroke-width="1.5" />
        <text x="42" y="22" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">22</text>
        <text x="42" y="35" text-anchor="middle" fill="var(--success)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">OPEN</text>

        <rect x="90" y="5" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--success)" stroke-width="1.5" />
        <text x="122" y="22" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">80</text>
        <text x="122" y="35" text-anchor="middle" fill="var(--success)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">OPEN</text>

        <rect x="170" y="5" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--success)" stroke-width="1.5" />
        <text x="202" y="22" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">443</text>
        <text x="202" y="35" text-anchor="middle" fill="var(--success)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">OPEN</text>

        <rect x="250" y="5" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--danger)" stroke-width="1.5" />
        <text x="282" y="22" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">3306</text>
        <text x="282" y="35" text-anchor="middle" fill="var(--danger)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">CLOSED</text>

        <rect x="10" y="65" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--success)" stroke-width="1.5" />
        <text x="42" y="82" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">8080</text>
        <text x="42" y="95" text-anchor="middle" fill="var(--success)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">OPEN</text>

        <rect x="90" y="65" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--danger)" stroke-width="1.5" />
        <text x="122" y="82" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">21</text>
        <text x="122" y="95" text-anchor="middle" fill="var(--danger)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">CLOSED</text>

        <rect x="170" y="65" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--danger)" stroke-width="1.5" />
        <text x="202" y="82" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">25</text>
        <text x="202" y="95" text-anchor="middle" fill="var(--danger)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">CLOSED</text>

        <rect x="250" y="65" width="65" height="40" rx="4" fill="rgba(255,255,255,0.03)" stroke="var(--danger)" stroke-width="1.5" />
        <text x="282" y="82" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono, monospace" font-size="10" font-weight="bold">445</text>
        <text x="282" y="95" text-anchor="middle" fill="var(--danger)" font-family="JetBrains Mono, monospace" font-size="8" font-weight="bold">CLOSED</text>
      </g>
      <!-- Scanner sweep beam -->
      <line x1="20" y1="10" x2="380" y2="10" stroke="var(--primary)" stroke-width="2" opacity="0.6">
        <animate attributeName="y1" values="10;150;10" dur="4s" repeatCount="indefinite" />
        <animate attributeName="y2" values="10;150;10" dur="4s" repeatCount="indefinite" />
      </line>
    </svg>`
  },
  tech_stack: {
    title: "Technology Stack fingerprinting",
    desc: "Fingerprints web application infrastructure, web servers, backend languages, and frontend libraries.",
    mechanism: "Analyzes specific HTTP response headers (e.g., 'Server', 'X-Powered-By'), inspects cookies patterns, and scrapes index HTML markup for unique CSS/JS file directory roots (e.g., wp-content, next/static).",
    impact: "Knowing target technologies helps identify target-specific vulnerabilities and CVE directories. E.g., disclosing PHP or Apache versions allows attackers to query public exploit indices.",
    command: "whatweb <target_url>\ncurl -I <target_url>",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <g transform="translate(100, 20)">
        <!-- Stack layers -->
        <g transform="translate(0, 100)">
          <polygon points="0,15 100,0 200,15 100,30" fill="none" stroke="var(--secondary)" stroke-width="1.5" />
          <polygon points="0,15 100,30 200,15 200,20 100,35 0,20" fill="var(--secondary)" opacity="0.4" />
          <text x="100" y="18" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono" font-size="9">OS / Cloud Layer</text>
        </g>
        <g transform="translate(0, 60)">
          <polygon points="0,15 100,0 200,15 100,30" fill="none" stroke="var(--primary)" stroke-width="1.5" />
          <polygon points="0,15 100,30 200,15 200,20 100,35 0,20" fill="var(--primary)" opacity="0.4" />
          <text x="100" y="18" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono" font-size="9">Web Server / Nginx</text>
          <animateTransform attributeName="transform" type="translate" values="0,60; 0,53; 0,60" dur="2s" repeatCount="indefinite" />
        </g>
        <g transform="translate(0, 20)">
          <polygon points="0,15 100,0 200,15 100,30" fill="none" stroke="var(--success)" stroke-width="1.5" />
          <polygon points="0,15 100,30 200,15 200,20 100,35 0,20" fill="var(--success)" opacity="0.4" />
          <text x="100" y="18" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono" font-size="9">App Engine / Framework</text>
          <animateTransform attributeName="transform" type="translate" values="0,20; 0,10; 0,20" dur="2.5s" repeatCount="indefinite" />
        </g>
      </g>
    </svg>`
  },
  headers: {
    title: "Security Headers Audit",
    desc: "Evaluates standard HTTP response headers to ensure browser-level vulnerability protection guidelines are in place.",
    mechanism: "Sends HEAD/GET requests to the root target URL, parses the returned HTTP headers map, and validates config constraints for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy.",
    impact: "Missing headers expose target visitors to Cross-Site Scripting (XSS), Clickjacking (UI Redressing), and sniffing attacks. A properly hardened site enforces browser security restrictions via response directives.",
    command: "curl -I -L -X GET https://target.com",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <!-- Packet Flow -->
      <rect x="50" y="50" width="100" height="90" rx="6" fill="rgba(255,255,255,0.03)" stroke="var(--border)" stroke-width="1" />
      <text x="100" y="75" text-anchor="middle" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="10">Web Server</text>
      
      <rect x="250" y="50" width="100" height="90" rx="6" fill="rgba(255,255,255,0.03)" stroke="var(--border)" stroke-width="1" />
      <text x="300" y="75" text-anchor="middle" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="10">Client Browser</text>
      
      <!-- Flow Arrow -->
      <line x1="160" y1="95" x2="240" y2="95" stroke="var(--danger)" stroke-width="2" stroke-dasharray="4 4">
        <animate attributeName="stroke-dashoffset" values="20;0" dur="2s" repeatCount="indefinite" />
      </line>
      
      <!-- Header badged labels -->
      <g transform="translate(200, 95)">
        <rect x="-35" y="-12" width="70" height="18" rx="3" fill="var(--danger)" opacity="0.9" />
        <text x="0" y="0" text-anchor="middle" fill="#fff" font-family="Inter, sans-serif" font-size="8" font-weight="bold">NO CSP</text>
      </g>
    </svg>`
  },
  subdomains: {
    title: "Subdomain Mapping",
    desc: "Discovers external DNS subdomains and associated servers mapped to the root target domain.",
    mechanism: "Queries DNS name servers recursively using a wordlist brute-force process. Resolves matching names (e.g. staging.target.com, dev.target.com) to active IP addresses.",
    impact: "Reveals the target's overall landscape footprint. Attackers seek out vulnerable legacy subdomains, administrative backdoors, or staging environments containing debug flags.",
    command: "dnsrecon -d target.com -D wordlist.txt\nsubfinder -d target.com",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <!-- Tree layout -->
      <circle cx="200" cy="40" r="16" fill="rgba(255,255,255,0.05)" stroke="var(--primary)" stroke-width="2" />
      <text x="200" y="44" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono" font-size="9" font-weight="bold">target.com</text>
      
      <!-- Branches -->
      <line x1="200" y1="56" x2="100" y2="110" stroke="var(--primary)" stroke-width="1.5" />
      <line x1="200" y1="56" x2="200" y2="110" stroke="var(--primary)" stroke-width="1.5" />
      <line x1="200" y1="56" x2="300" y2="110" stroke="var(--primary)" stroke-width="1.5" />
      
      <circle cx="100" cy="120" r="12" fill="rgba(255,255,255,0.05)" stroke="var(--secondary)" stroke-width="1.5" />
      <text x="100" y="123" text-anchor="middle" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="8">dev</text>
      
      <circle cx="200" cy="120" r="12" fill="rgba(255,255,255,0.05)" stroke="var(--secondary)" stroke-width="1.5" />
      <text x="200" y="123" text-anchor="middle" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="8">www</text>
      
      <circle cx="300" cy="120" r="12" fill="rgba(255,255,255,0.05)" stroke="var(--secondary)" stroke-width="1.5" />
      <text x="300" y="123" text-anchor="middle" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="8">api</text>
    </svg>`
  },
  directories: {
    title: "Directory Discovery (Dir Buster)",
    desc: "Performs brute-force directory fuzzy scans to discover hidden pages, configuration settings, or backup files.",
    mechanism: "Fuzzes directory path endings (like /admin, /.git, /backup.sql) using wordlists. Detects resource responses based on HTTP Status Codes (e.g. 200 OK, 403 Forbidden vs 404 Not Found).",
    impact: "Uncovers exposed system configuration endpoints, backup zip files, git repositories, or vulnerable admin entry points that shouldn't be publicly visible.",
    command: "gobuster dir -u https://target.com -w wordlist.txt\ndirb https://target.com",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <!-- Directory Tree Scanning -->
      <g transform="translate(60, 20)">
        <rect x="0" y="0" width="280" height="150" rx="6" fill="rgba(255,255,255,0.02)" stroke="var(--border)" stroke-width="1" />
        
        <g transform="translate(20, 15)">
          <text x="0" y="15" fill="var(--success)" font-family="JetBrains Mono" font-size="10">✓ /index.html [200]</text>
          <text x="0" y="35" fill="var(--success)" font-family="JetBrains Mono" font-size="10">✓ /assets/css/ [200]</text>
          <text x="0" y="55" fill="var(--danger)" font-family="JetBrains Mono" font-size="10">⚡ /.env [403 Forbidden]</text>
          <text x="0" y="75" fill="var(--warn)" font-family="JetBrains Mono" font-size="10">🔍 /admin/login [200]</text>
          <text x="0" y="95" fill="var(--text-muted)" font-family="JetBrains Mono" font-size="10">✗ /config.zip [404]</text>
        </g>
        
        <!-- Fuzzing cursor indicator -->
        <g transform="translate(20, 130)">
          <text x="0" y="0" fill="var(--primary)" font-family="JetBrains Mono" font-size="10" font-weight="bold">FUZZING PATH: /secrets/...</text>
          <rect x="155" y="-9" width="6" height="10" fill="var(--primary)">
            <animate attributeName="opacity" values="0;1;0" dur="0.8s" repeatCount="indefinite" />
          </rect>
        </g>
      </g>
    </svg>`
  },
  ssl: {
    title: "SSL/TLS Certificate Audit",
    desc: "Audits target HTTPS certificate validation, expiration parameters, trust chains, and cryptography settings.",
    mechanism: "Establishes standard TCP handshake, queries the certificate chain, and reads expiration timestamps, domain name matching (SAN), issuer configurations, and security protocols (TLS 1.2/1.3).",
    impact: "Expired or mismatched certificates trigger prominent warning pages to target users. Weak TLS protocols (like TLS 1.0/1.1) or legacy ciphers make target traffic vulnerable to eavesdropping and decryption (MitM).",
    command: "openssl s_client -connect target.com:443 -tls1_3",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <!-- Padlock graphic -->
      <g transform="translate(160, 25)">
        <rect x="15" y="45" width="50" height="40" rx="5" fill="none" stroke="var(--success)" stroke-width="3" />
        <path d="M25,45 V25 A15,15 0 0,1 55,25 V45" fill="none" stroke="var(--success)" stroke-width="3" stroke-linecap="round" />
        <!-- Keyhole -->
        <circle cx="40" cy="60" r="4" fill="var(--success)" />
        <line x1="40" y1="64" x2="40" y2="72" stroke="var(--success)" stroke-width="2.5" />
      </g>
      <text x="200" y="145" text-anchor="middle" fill="var(--text)" font-family="JetBrains Mono" font-size="10">TLS 1.3 Handshake Secured</text>
      <text x="200" y="165" text-anchor="middle" fill="var(--success)" font-family="JetBrains Mono" font-size="9">Certificate expires in 85 days</text>
    </svg>`
  },
  dns: {
    title: "DNS Mail Security Audit",
    desc: "Validates active SPF and DMARC TXT configurations to evaluate email spoofing susceptibility.",
    mechanism: "Performs remote DNS TXT queries against the root target domain and parses DNS answers to locate active SPF rules and DMARC enforcement policies.",
    impact: "Unconfigured or poorly constructed SPF/DMARC settings allow malicious actors to forge emails pretending to originate from the target domain. Hardening DNS records prevents phishing attacks.",
    command: "dig txt target.com\ndig txt _dmarc.target.com",
    visual: `<svg viewBox="0 0 400 200" width="100%" height="100%">
      <!-- Mail spoofing check -->
      <g transform="translate(70, 30)">
        <rect x="0" y="10" width="260" height="100" rx="8" fill="rgba(255,255,255,0.02)" stroke="var(--border)" stroke-width="1.5" />
        
        <g transform="translate(15, 20)">
          <text x="0" y="15" fill="var(--success)" font-family="JetBrains Mono" font-size="9">SPF: v=spf1 include:_spf.google.com ~all</text>
          <text x="0" y="35" fill="var(--success)" font-family="JetBrains Mono" font-size="9">DMARC: v=DMARC1; p=quarantine; pct=100</text>
          <line x1="0" y1="50" x2="230" y2="50" stroke="var(--border)" stroke-width="0.5" opacity="0.3" />
          <text x="0" y="70" fill="var(--success)" font-family="JetBrains Mono" font-size="10" font-weight="bold">STATUS: Email Spoofing Protected</text>
        </g>
      </g>
      
      <!-- Envelope shield -->
      <g transform="translate(300, 75)">
        <path d="M0,0 L20,15 L40,0 L40,30 L0,30 Z" fill="none" stroke="var(--success)" stroke-width="1.5" />
        <path d="M0,0 L20,15 L40,0" fill="none" stroke="var(--success)" stroke-width="1.5" />
      </g>
    </svg>`
  }
};

// Show Tool Details Modal
function showToolDetails(toolId) {
  const data = toolDetailsData[toolId];
  if (!data) return;
  
  document.getElementById("modalToolTitle").textContent = data.title;
  document.getElementById("modalToolVisual").innerHTML = data.visual;
  document.getElementById("modalToolDesc").textContent = data.desc;
  document.getElementById("modalToolMechanism").textContent = data.mechanism;
  document.getElementById("modalToolImpact").textContent = data.impact;
  document.getElementById("modalToolCommand").textContent = data.command;
  
  const modal = document.getElementById("toolDetailsModal");
  modal.classList.add("active");
}

// Close Tool Details Modal
function closeToolModal() {
  const modal = document.getElementById("toolDetailsModal");
  modal.classList.remove("active");
}

function closeToolModalOnOuterClick(e) {
  if (e.target === document.getElementById("toolDetailsModal")) {
    closeToolModal();
  }
}

