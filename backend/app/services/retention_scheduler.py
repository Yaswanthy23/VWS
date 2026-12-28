"""
Periodic Database Retention Scheduler.

Uses standard-library asyncio (no external scheduler dependencies) integrated
into FastAPI's lifespan. Runs retention in a worker thread via asyncio.to_thread
so API request handling is never blocked, enforces single-execution locking,
delays initial execution past startup, and handles shutdown cleanly.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.logging import logger
from app.services.retention_service import retention_exec_lock, run_retention_cycle


class RetentionScheduler:
    """Single-worker periodic retention scheduler with concurrency protection."""

    def __init__(
        self,
        session_factory: Callable[[], Session] = SessionLocal,
        *,
        interval_seconds: Optional[float] = None,
        initial_delay_seconds: Optional[float] = None,
    ) -> None:
        self._session_factory = session_factory
        self._interval_seconds = (
            float(settings.RETENTION_INTERVAL_HOURS) * 3600.0
            if interval_seconds is None
            else float(interval_seconds)
        )
        self._initial_delay_seconds = (
            float(settings.RETENTION_INITIAL_DELAY_SECONDS)
            if initial_delay_seconds is None
            else float(initial_delay_seconds)
        )
        self._exec_lock = retention_exec_lock
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._running_job = False
        self._last_run_at: Optional[str] = None
        self._last_report: Optional[Dict[str, Any]] = None
        self._last_error: Optional[str] = None

    @property
    def is_started(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def is_job_running(self) -> bool:
        return self._running_job

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": bool(settings.RETENTION_ENABLED),
            "scheduler_running": self.is_started,
            "job_in_progress": self._running_job,
            "interval_seconds": self._interval_seconds,
            "initial_delay_seconds": self._initial_delay_seconds,
            "last_run_at": self._last_run_at,
            "last_error": self._last_error,
            "last_total_deleted": self._last_report.get("total_deleted") if self._last_report else None,
        }

    def run_once_sync(self, *, dry_run: bool = False) -> Optional[Dict[str, Any]]:
        """
        Execute one retention cycle synchronously under a non-blocking single-run lock.
        Returns None if another retention job is already running.
        """
        if not self._exec_lock.acquire(blocking=False):
            logger.warning("[retention] Skipping retention run because another job is already in progress.")
            return None

        self._running_job = True
        try:
            logger.info("[retention] Starting database retention cycle (dry_run=%s).", dry_run)
            with self._session_factory() as db:
                report = run_retention_cycle(db, dry_run=dry_run)
            self._last_run_at = datetime.now(timezone.utc).isoformat()
            self._last_report = report
            self._last_error = "; ".join(report["errors"]) if report.get("errors") else None
            logger.info(
                "[retention] Completed retention cycle (dry_run=%s, eligible=%s, deleted=%s, errors=%s).",
                dry_run,
                report.get("total_eligible"),
                report.get("total_deleted"),
                len(report.get("errors") or []),
            )
            return report
        except Exception as exc:
            self._last_run_at = datetime.now(timezone.utc).isoformat()
            self._last_error = f"{type(exc).__name__}: {exc}"
            logger.exception("[retention] Retention cycle failed: %s", type(exc).__name__)
            return None
        finally:
            self._running_job = False
            self._exec_lock.release()

    async def start(self) -> None:
        if self.is_started:
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop(), name="vws-retention-scheduler")
        logger.info(
            "[retention] Scheduler started (initial_delay=%ss, interval=%ss).",
            self._initial_delay_seconds,
            self._interval_seconds,
        )

    async def stop(self, timeout_seconds: float = 10.0) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=timeout_seconds)
            except asyncio.TimeoutError:
                self._task.cancel()
                try:
                    await self._task
                except asyncio.CancelledError:
                    pass
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("[retention] Scheduler stopped cleanly.")

    async def _wait_or_stop(self, seconds: float) -> bool:
        """Wait for `seconds` or until stop_event is set. Returns True if stopped."""
        if seconds <= 0:
            return bool(self._stop_event and self._stop_event.is_set())
        if self._stop_event is None:
            await asyncio.sleep(seconds)
            return False
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
            return True
        except asyncio.TimeoutError:
            return False

    async def _loop(self) -> None:
        try:
            if await self._wait_or_stop(self._initial_delay_seconds):
                return
            while True:
                await asyncio.to_thread(self.run_once_sync, dry_run=False)
                if await self._wait_or_stop(self._interval_seconds):
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("[retention] Scheduler loop exited unexpectedly: %s", type(exc).__name__)


retention_scheduler = RetentionScheduler()
