"""
APScheduler — collecte proactive Maroc National Threat Intelligence.
Intervalle : 45 minutes (fenêtre 30–60 min demandée).
"""
from __future__ import annotations

from loguru import logger

_scheduler = None


def start_morocco_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        return
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
    except ImportError:
        logger.warning("apscheduler manquant — collecte Maroc manuelle uniquement")
        return

    from app.services import morocco_intel

    sched = BackgroundScheduler(timezone="UTC")

    def _job():
        try:
            items = morocco_intel.collect_all(force=True)
            logger.info(f"[Maroc NT] re-scan: {len(items)} items")
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[Maroc NT] job error: {exc}")

    sched.add_job(_job, "interval", minutes=45, id="morocco_nt_collect", replace_existing=True)
    sched.start()
    _scheduler = sched
    import threading
    threading.Thread(target=_job, daemon=True, name="morocco-nt-bootstrap").start()
    logger.info("APScheduler Maroc NT démarré (intervalle 45 min)")


def stop_morocco_scheduler() -> None:
    global _scheduler
    if _scheduler is None:
        return
    try:
        _scheduler.shutdown(wait=False)
    except Exception:  # noqa: BLE001
        pass
    _scheduler = None
