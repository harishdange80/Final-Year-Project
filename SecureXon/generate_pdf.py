"""
generate_pdf.py — Generates a PDF version of the SecureXon Team Presentation & Preparation Guide.
Uses ReportLab (already included in SecureXon requirements).
Run: python generate_pdf.py
"""

import os
import sys

def create_presentation_pdf(output_path="SecureXon_Team_Prep_Guide.pdf"):
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
    except ImportError:
        print("ReportLab is not installed. Please run: pip install reportlab")
        return

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#00d4ff"),
        alignment=1, # Center
        spaceAfter=15
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#333333"),
        alignment=1,
        spaceAfter=20
    )

    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=18,
        textColor=colors.HexColor("#1a202c"),
        spaceBefore=12,
        spaceAfter=8
    )

    h2_style = ParagraphStyle(
        'SectionH2',
        parent=styles['Heading3'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#008080"),
        spaceBefore=8,
        spaceAfter=4
    )

    body_style = ParagraphStyle(
        'BodyTextCustom',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#2d3748"),
        spaceAfter=6
    )

    script_style = ParagraphStyle(
        'ScriptBox',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1a365d"),
        backColor=colors.HexColor("#f0f4f8"),
        borderColor=colors.HexColor("#cbd5e0"),
        borderWidth=1,
        borderPadding=8,
        spaceAfter=10
    )

    qa_q_style = ParagraphStyle(
        'QAQuestion',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10,
        leading=13,
        textColor=colors.HexColor("#c53030"),
        spaceBefore=6,
        spaceAfter=2
    )

    qa_a_style = ParagraphStyle(
        'QAAnswer',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#2b6cb0"),
        spaceAfter=8
    )

    story = []

    # Title Banner
    story.append(Paragraph("⚡ SecureXon (v2) — Team Presentation & Preparation Guide", title_style))
    story.append(Paragraph("Comprehensive Member Roles, Technical Concepts, Hinglish Scripts, & Panel Q&A", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#00d4ff"), spaceAfter=15))

    # Intro overview
    story.append(Paragraph("<b>Notice for the Team:</b> Each member gets a dedicated 1-page section containing exact screen actions, Hinglish presentation speech, and 5 technical interview Q&A pairs.", body_style))
    story.append(Spacer(1, 10))

    # MEMBER 1
    story.append(Paragraph("👤 MEMBER 1: Project Lead & System Architect", h1_style))
    story.append(Paragraph("<b>Focus:</b> Introduction, Problem Statement, System Architecture, & Core Tech Stack", h2_style))
    story.append(Paragraph("<b>Technical Concepts:</b> Flask Application Factory pattern (`create_app()`), Modular Blueprints (`auth`, `main`, `api`, `soc`), SQLite3 custom storage layer with parameterized SQL, ThreadPoolExecutor background queue.", body_style))
    
    script_m1 = (
        "<b>🗣️ PRESENTATION SCRIPT (Hinglish):</b><br/>"
        "<i>\"Good morning/afternoon everyone. Mera naam [Member 1] hai, aur mai SecureXon ka Lead Architect hu...<br/>"
        "1. <b>Problem Statement:</b> Traditional scanners complex hote hain aur raw data dete hain. SecureXon visual, rapid reconnaissance aur AI threat analysis ek single interface me lata hai.<br/>"
        "2. <b>Architecture:</b> Flask Application Factory pattern, Blueprints separation, custom SQLite3 storage layer for zero SQL injection risk, aur ThreadPoolExecutor worker pool for background non-blocking execution.\"</i>"
    )
    story.append(Paragraph(script_m1, script_style))

    story.append(Paragraph("<b>❓ Technical Q&A for Member 1:</b>", h2_style))
    m1_qas = [
        ("Q1: Why choose Flask over Django or FastAPI?", "Flask lightweight aur unopinionated hai, jisse custom thread pool queues aur custom SQLite wrappers banana easy rha. Django me unnecessary ORM overhead hota."),
        ("Q2: Why SQLite instead of PostgreSQL?", "SecureXon portable toolkit hai. SQLite zero-config disk storage (`securitry.sqlite3`) deta hai. Parameterized queries (`?`) se SQL injection risk zero hai."),
        ("Q3: How do you handle concurrency?", "ThreadPoolExecutor worker pool background thread me network scans execute karta hai, jisse Flask main HTTP thread block nahi hota."),
        ("Q4: What is Application Factory Pattern?", "`create_app()` function dynamic application initialization allow karta hai, jisse testing (`pytest`) aur production configs seamlessly swap hoti hain."),
        ("Q5: How do you prevent SQL Injection?", "Raw string concatenation zero hai. Saare queries `cursor.execute(sql, params)` parameterized format follow karte hain.")
    ]
    for q, a in m1_qas:
        story.append(Paragraph(q, qa_q_style))
        story.append(Paragraph("<b>Ans:</b> " + a, qa_a_style))

    story.append(PageBreak())

    # MEMBER 2
    story.append(Paragraph("👤 MEMBER 2: Security Reconnaissance Specialist", h1_style))
    story.append(Paragraph("<b>Focus:</b> Recon Modules, Threaded Port Scanner, Technology Fingerprinting, & PDF Reporting", h2_style))
    story.append(Paragraph("<b>Technical Concepts:</b> Socket connection probing, TCP Banner Grabbing (SSH/HTTP), Security Headers auditing (HSTS, CSP, X-Frame-Options), 40KB DOM regex fingerprinting, ReportLab PDF generation.", body_style))

    script_m2 = (
        "<b>🗣️ PRESENTATION SCRIPT (Hinglish):</b><br/>"
        "<i>\"Thank you [Member 1]. Mera naam [Member 2] hai. Mai core scanning engine explore karwaunga...<br/>"
        "1. <b>Live Scan:</b> Target `scanme.nmap.org` par scan start karenge. AJAX polling (`scanner.js`) real-time status update karti hai.<br/>"
        "2. <b>Recon Modules:</b> Threaded TCP port scanner with banner grabbing, 7 Security Headers auditor, HTML DOM fingerprinting, aur Subdomain/Directory brute-forcing.<br/>"
        "3. <b>PDF Export:</b> ReportLab library instantaneously clean executive PDF report generate kar deti hai with 0-100 risk score.\"</i>"
    )
    story.append(Paragraph(script_m2, script_style))

    story.append(Paragraph("<b>❓ Technical Q&A for Member 2:</b>", h2_style))
    m2_qas = [
        ("Q1: How does Banner Grabbing work?", "TCP socket `connect()` ke baad welcome bytes read karte hain (e.g., `SSH-2.0-OpenSSH_8.2p1` ya `Server: Apache/2.4.41`) to extract exact service version."),
        ("Q2: How is Risk Score (0-100) calculated?", "Weighted math model: Missing CSP/HSTS (+15 pts), Open Sensitive Ports (+20 pts), Admin Directories (+25 pts), Outdated CVEs (+30 pts). Total normalized 0-100."),
        ("Q3: How do you prevent IP blocking during directory discovery?", "Custom HTTP client (`http_client.py`) standard headers, timeouts (`2.0s`), aur HTTP retry adapters apply karta hai."),
        ("Q4: How does Tech Fingerprinting work without JS execution?", "HTML DOM static signature regex (e.g. `/wp-content/`, `data-reactroot`) aur response headers (`X-Powered-By`) check hote hain."),
        ("Q5: How do you avoid socket descriptor leaks?", "Every socket uses `with socket.socket() as s:` context managers with strict timeouts (`0.6s`). ThreadPool workers properly join upon finish.")
    ]
    for q, a in m2_qas:
        story.append(Paragraph(q, qa_q_style))
        story.append(Paragraph("<b>Ans:</b> " + a, qa_a_style))

    story.append(PageBreak())

    # MEMBER 3
    story.append(Paragraph("👤 MEMBER 3: Security & Defense Engineer", h1_style))
    story.append(Paragraph("<b>Focus:</b> SSRF Guard, Input Validation, IP Obfuscation Defense, & System Hardening", h2_style))
    story.append(Paragraph("<b>Technical Concepts:</b> Server-Side Request Forgery risks, DNS pre-resolution validation, Decimal/Hex IP normalization, AWS Metadata API (`169.254.169.254`) blocking, Flask-Limiter rate limits, PBKDF2-SHA256 password hashing.", body_style))

    script_m3 = (
        "<b>🗣️ PRESENTATION SCRIPT (Hinglish):</b><br/>"
        "<i>\"Thank you [Member 2]. Mera naam [Member 3] hai. Mai system ke security controls samjhaunga...<br/>"
        "1. <b>SSRF Guard Demo:</b> Screen par `127.0.0.1` type karke scan block alert dikhayenge. Domain resolve karke check hota hai. Private, Loopback, aur AWS Metadata (`169.254.169.254`) range block hoti hai.<br/>"
        "2. <b>IP Obfuscation Defense:</b> Decimal IPs (`2130706433`) aur Hex IPs (`0x7f000001`) automatically normalize hoke block hote hain.<br/>"
        "3. <b>System Defense:</b> PBKDF2-SHA256 password hashing, Flask-Limiter (12 req/min), aur CSRF token validation.\"</i>"
    )
    story.append(Paragraph(script_m3, script_style))

    story.append(Paragraph("<b>❓ Technical Q&A for Member 3:</b>", h2_style))
    m3_qas = [
        ("Q1: What is SSRF and why is it dangerous?", "SSRF me attacker server ko trick karke internal IPs (`127.0.0.1`, AWS metadata) scan karwata hai to steal internal data/cloud tokens."),
        ("Q2: How does SSRF Guard handle Decimal/Hex IPs?", "`parse_raw_ip()` function integer/hex strings ko standard `IPv4Address` object me cast karke boolean checks (`is_loopback`, `is_private`) karta hai."),
        ("Q3: How do you protect AWS Cloud Metadata?", "`ip.is_link_local` check `169.254.0.0/16` range ko strictly intercept karke abort kar deta hai."),
        ("Q4: How does Flask-Limiter prevent DoS attacks?", "Per-IP limit tracking enforce karta hai (12 scans/min). Breach par server `HTTP 429 Too Many Requests` status return karta hai."),
        ("Q5: Why PBKDF2-SHA256 instead of MD5/SHA256?", "MD5/plain SHA256 GPU rainbow table cracking ke liye vulnerable hain. PBKDF2-SHA256 thousands of iterations + random salt apply karta hai.")
    ]
    for q, a in m3_qas:
        story.append(Paragraph(q, qa_q_style))
        story.append(Paragraph("<b>Ans:</b> " + a, qa_a_style))

    story.append(PageBreak())

    # MEMBER 4
    story.append(Paragraph("👤 MEMBER 4: AI SOC & Threat Intelligence Lead", h1_style))
    story.append(Paragraph("<b>Focus:</b> Google Gemini 2.0 Flash AI Integration, Dynamic CVE Filtering, & MITRE ATT&CK Matrix", h2_style))
    story.append(Paragraph("<b>Technical Concepts:</b> `gemini-2.0-flash` API wrapper, Prompt context engineering, NVD API v2 CPE mapping, OpenRouter AI False-Positive filtering, Syslog regex threat engine, MITRE ATT&CK Tactic/Technique mapping.", body_style))

    script_m4 = (
        "<b>🗣️ PRESENTATION SCRIPT (Hinglish):</b><br/>"
        "<i>\"Thank you [Member 3]. Mera naam [Member 4] hai. Mai AI SOC Analyst & Intelligence feature dikhaunga...<br/>"
        "1. <b>AI SOC Analyst (Gemini 2.0 Flash):</b> Executive Briefing button se seconds me risk summary generate hoti hai. Developer Chatbot me direct fix queries (e.g. CSP header fix code) pooch sakte hain.<br/>"
        "2. <b>AI False-Positive CVE Filter:</b> NVD API se aaye raw CVEs ko Gemini host profile ke sath validate karke Windows-only bugs ko Linux system se filter out karta hai.<br/>"
        "3. <b>SOC Console & MITRE ATT&CK:</b> `/soc` tab me syslogs upload hoke regex threat rules se match hote hain aur MITRE ATT&CK Tactics (T1190) me map ho jate hain.\"</i>"
    )
    story.append(Paragraph(script_m4, script_style))

    story.append(Paragraph("<b>❓ Technical Q&A for Member 4:</b>", h2_style))
    m4_qas = [
        ("Q1: How do you prevent AI hallucinations?", "`analyst_engine.py` JSON metrics ka structured prompt banata hai with low temperature (`0.4`) for deterministic security remediation."),
        ("Q2: How does AI False-Positive Filter work?", "OpenRouter Gemini call host OS/version aur raw CVE list compare karke instruction follow karta hai: 'Filter non-applicable CVEs and return JSON'."),
        ("Q3: What if Gemini API fails or internet drops?", "Graceful fallback rule-based engine pre-defined static security briefings return kar deta hai so application never crashes."),
        ("Q4: How are Syslogs mapped to MITRE ATT&CK?", "Regex matching SQLi/Brute-force attacks detect karti hai. Pre-defined dictionary matches threats to MITRE Tactic (Initial Access) & Technique (T1190)."),
        ("Q5: Why Gemini 2.0 Flash over GPT-4o?", "`gemini-2.0-flash` sub-second latency, precise JSON parsing, aur cost-efficiency provide karta hai jo real-time security briefings ke liye ideal hai.")
    ]
    for q, a in m4_qas:
        story.append(Paragraph(q, qa_q_style))
        story.append(Paragraph("<b>Ans:</b> " + a, qa_a_style))

    doc.build(story)
    print(f"PDF successfully generated: {output_path}")

if __name__ == "__main__":
    output = "SecureXon_Team_Prep_Guide.pdf"
    if len(sys.argv) > 1:
        output = sys.argv[1]
    create_presentation_pdf(output)
