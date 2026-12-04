# ═══════════════════════════════════════════════════════════
# SECURITRY v2 — Dockerfile
# Base: python:3.12-slim (Debian Bookworm)
# Runs via gunicorn (2 workers) on port 5000.
# Non-root user "appuser" for defence-in-depth.
# ═══════════════════════════════════════════════════════════

FROM python:3.12-slim

# ── OS-level dependencies ───────────────────────────────────
# nmap is optional; only needed if a native port scanner is added later.
# Kept minimal for a small image footprint.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        gcc \
    && rm -rf /var/lib/apt/lists/*

# ── Create non-root user ────────────────────────────────────
RUN addgroup --system appgroup \
    && adduser  --system --ingroup appgroup --no-create-home appuser

# ── Working directory ───────────────────────────────────────
WORKDIR /app

# ── Install Python dependencies (cached layer) ──────────────
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# ── Copy application source ─────────────────────────────────
COPY . .

# ── Create persistent mount points ─────────────────────────
RUN mkdir -p /app/instance /app/logs \
    && chown -R appuser:appgroup /app/instance /app/logs

# ── Switch to non-root user ─────────────────────────────────
USER appuser

# ── Expose port ─────────────────────────────────────────────
EXPOSE 5000

# ── Health check ────────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:5000/ || exit 1

# ── Start server ─────────────────────────────────────────────
# 2 worker processes; adjust WEB_CONCURRENCY env var to override.
CMD ["sh", "-c", "gunicorn -w ${WEB_CONCURRENCY:-2} -b 0.0.0.0:5000 --timeout 120 --access-logfile - 'run:app'"]
