"""
APScheduler-based background job scheduler.
Handles recurring scan jobs — daily / weekly auto-rescans.
"""

import json
import logging
import time
from datetime import datetime, timedelta

log = logging.getLogger(__name__)

_scheduler = None


def init_scheduler(app):
    """Initialise APScheduler and start the background job."""
    global _scheduler
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        from apscheduler.triggers.interval import IntervalTrigger

        _scheduler = BackgroundScheduler(daemon=True)
        _scheduler.add_job(
            func=_run_due_scans,
            args=[app],
            trigger=IntervalTrigger(minutes=5),
            id="scheduled_scan_runner",
            replace_existing=True,
        )
        _scheduler.start()
        log.info("APScheduler started — checking for due scans every 5 minutes.")
    except ImportError:
        log.warning("APScheduler not installed — scheduled scans feature disabled. Run: pip install APScheduler")
    except Exception as exc:
        log.error("Failed to start APScheduler: %s", exc)


def _compute_next_run(frequency: str, from_dt: datetime | None = None) -> str:
    """Compute the next_run_at ISO timestamp based on frequency."""
    base = from_dt or datetime.utcnow()
    if frequency == "hourly":
        nxt = base + timedelta(hours=1)
    elif frequency == "weekly":
        nxt = base + timedelta(weeks=1)
    else:  # daily
        nxt = base + timedelta(days=1)
    return nxt.isoformat() + "Z"


def _run_due_scans(app):
    """Check for due scheduled scans and submit them to the scan queue."""
    # Use app directly — it is the real Flask app object, not a proxy.
    # Calling _get_current_object() on a plain app raises AttributeError.
    with app.app_context():
        from .storage import (
            get_due_scheduled_scans,
            update_scheduled_scan_last_run,
            insert_pending_scan,
            log_scheduler_run,
        )
        from .scanner_queue import submit_scan_job

        db_path = app.config["DB_PATH"]
        now_iso = datetime.utcnow().isoformat() + "Z"

        due = get_due_scheduled_scans(db_path, now_iso)
        if not due:
            return

        log.info("APScheduler: found %d due scheduled scans", len(due))

        for sched in due:
            t_start = time.perf_counter()
            hostname = sched.get("hostname", "unknown")
            user_id = sched.get("user_id")
            sched_id = sched.get("id")
            try:
                url = sched["target_url"]
                options = json.loads(sched.get("options_json") or "{}")

                # Queue the scan — pass the plain app object (no proxy wrapping needed)
                scan_id = insert_pending_scan(db_path, url, hostname, user_id=user_id)
                submit_scan_job(app, scan_id, user_id, url, hostname, options)

                # Update timestamps
                now = datetime.utcnow()
                next_run = _compute_next_run(sched["frequency"], now)
                update_scheduled_scan_last_run(
                    db_path, sched_id,
                    now.isoformat() + "Z",
                    next_run
                )

                elapsed = int((time.perf_counter() - t_start) * 1000)
                log_scheduler_run(
                    db_path, sched_id, user_id, hostname,
                    status="success", scan_id=scan_id, elapsed_ms=elapsed
                )
                log.info(
                    "Scheduled scan fired: sched_id=%d hostname=%s user_id=%d elapsed_ms=%d",
                    sched_id, hostname, user_id, elapsed,
                )

            except Exception as exc:
                elapsed = int((time.perf_counter() - t_start) * 1000)
                log.error("Scheduled scan failed for sched_id=%s: %s", sched_id, exc)
                try:
                    log_scheduler_run(
                        db_path, sched_id, user_id, hostname,
                        status="error", elapsed_ms=elapsed, error=str(exc)
                    )
                except Exception as log_err:
                    log.error("Failed to write scheduler_logs entry: %s", log_err)


def shutdown_scheduler():
    """Gracefully stop the scheduler."""
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
        log.info("APScheduler shut down.")
