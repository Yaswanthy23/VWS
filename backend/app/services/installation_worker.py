"""
P5.5 – Installation Worker Registry
=====================================
Manages a dict of asyncio.Task objects — one per VM ID — running
InstallationOrchestrator.run_installation().

Design:
  - Prevents duplicate tasks for the same VM.
  - Provides cancel_all() for clean shutdown.
  - Single-worker FastAPI (in-memory asyncio tasks only).
"""

from __future__ import annotations

import asyncio
from typing import Dict, Optional, TYPE_CHECKING

from app.core.database import SessionLocal
from app.core.logging import logger

if TYPE_CHECKING:
    from app.services.installation_orchestrator import InstallationOrchestrator


class InstallationWorkerRegistry:
    """
    Registry that maps vm_id → running asyncio.Task.
    Thread-safe within a single-worker asyncio event loop.
    """

    def __init__(self):
        self._tasks: Dict[int, asyncio.Task] = {}
        self._orchestrator: Optional["InstallationOrchestrator"] = None

    def set_orchestrator(self, orchestrator: Optional["InstallationOrchestrator"]) -> None:
        """Inject the orchestrator instance (called during lifespan startup)."""
        self._orchestrator = orchestrator

    def has_orchestrator(self) -> bool:
        """Return True if an orchestrator has been registered."""
        return self._orchestrator is not None

    def get_orchestrator(self) -> Optional["InstallationOrchestrator"]:
        """Return the registered orchestrator, if any."""
        return self._orchestrator

    def is_running(self, vm_id: int) -> bool:
        """Return True if an active (non-done) task exists for vm_id."""
        task = self._tasks.get(vm_id)
        return task is not None and not task.done()

    def submit_installation(self, vm_id: int) -> bool:
        """
        Submit an installation task for vm_id.
        Returns True if task was submitted, False if already running.
        Raises RuntimeError if orchestrator not set.
        """
        if self._orchestrator is None:
            raise RuntimeError(
                "InstallationWorkerRegistry has no orchestrator set. "
                "Call set_orchestrator() during app startup."
            )
        if self.is_running(vm_id):
            logger.info(
                "[worker] Installation already running for VM %d – skipping duplicate submit",
                vm_id
            )
            return False

        task = asyncio.create_task(
            self._orchestrator.run_installation(vm_id),
            name=f"install-vm-{vm_id}",
        )
        self._tasks[vm_id] = task

        # Register a done-callback to clean up the slot and log outcome
        def _on_done(t: asyncio.Task, _vm_id: int = vm_id) -> None:
            self._tasks.pop(_vm_id, None)
            if t.cancelled():
                logger.info("[worker] VM %d installation task cancelled", _vm_id)
            elif t.exception():
                logger.error(
                    "[worker] VM %d installation task raised: %s",
                    _vm_id, t.exception()
                )
            else:
                logger.info("[worker] VM %d installation task completed successfully", _vm_id)

        task.add_done_callback(_on_done)

        logger.info("[worker] Submitted installation task for VM %d (task: %s)", vm_id, task.get_name())
        return True

    def retry_installation(self, vm_id: int, db=None) -> bool:
        """
        Safely retries a FAILED installation.
        Never allows retrying a READY or currently active installation,
        and enforces VWS_MANAGED ownership before scheduling any work.
        """
        from app.models.domain import InstallationStatus
        from app.models.orm import VMInstallationRecord, VMRecord
        from app.services.vm_service import VMService

        if self.is_running(vm_id):
            return False

        owns_session = db is None
        session = db if db is not None else SessionLocal()
        try:
            vm_record = session.query(VMRecord).filter_by(id=vm_id).first()
            if not vm_record:
                raise ValueError(f"Virtual machine with ID {vm_id} not found.")
            VMService._assert_vws_managed(vm_record, "RETRY_INSTALLATION")

            record = session.query(VMInstallationRecord).filter_by(vm_id=vm_id).first()
            if not record:
                raise ValueError(f"No installation record found for VM {vm_id}.")
            if record.status == InstallationStatus.READY:
                raise RuntimeError("Cannot retry an already-installed (READY) VM.")
            if record.status != InstallationStatus.FAILED:
                raise RuntimeError(f"Cannot retry installation from state '{record.status}'.")
            if not record.seed_iso_path or not record.boot_iso_path:
                raise RuntimeError("Cannot retry installation: installation media paths are no longer available.")

            record.status = InstallationStatus.INSTALLATION_PENDING
            record.error_message = None
            record.completed_at = None
            record.phase_detail = "Queued for installation retry"
            session.commit()
        finally:
            if owns_session:
                session.close()

        return self.submit_installation(vm_id)

    async def recover_pending_installations(self) -> None:
        """
        Called on startup: re-submits any VMs that were in a non-terminal
        installation state when the server last stopped.
        Never automatically reinstalls READY or FAILED VMs.
        """
        from app.models.orm import VMInstallationRecord
        from app.services.installation_orchestrator import RESUMABLE_STATUSES

        db = SessionLocal()
        try:
            pending_records = (
                db.query(VMInstallationRecord)
                .filter(VMInstallationRecord.status.in_(list(RESUMABLE_STATUSES)))
                .all()
            )
            if not pending_records:
                logger.info("[worker] No pending installations to recover on startup")
            else:
                logger.info(
                    "[worker] Recovering %d pending installation(s) on startup",
                    len(pending_records)
                )
                for record in pending_records:
                    self.submit_installation(record.vm_id)

            # Recover any deferred seed ISO cleanups (e.g. previous WinError 32 lock)
            deferred_cleanups = (
                db.query(VMInstallationRecord)
                .filter(
                    VMInstallationRecord.seed_cleanup_pending.is_(True),
                    VMInstallationRecord.seed_iso_path.isnot(None),
                )
                .all()
            )
            if deferred_cleanups and self._orchestrator is not None:
                logger.info(
                    "[worker] Retrying %d deferred seed ISO cleanup(s) on startup",
                    len(deferred_cleanups),
                )
                for rec in deferred_cleanups:
                    await self._orchestrator.cleanup_pending_seed_iso(rec.vm_id)
        except Exception as exc:
            logger.warning("[worker] Error during installation recovery: %s", exc)
        finally:
            db.close()

    async def cancel_all(self) -> None:
        """Cancel all running installation tasks. Called during app shutdown."""
        if not self._tasks:
            return
        logger.info("[worker] Cancelling %d active installation task(s)...", len(self._tasks))
        for vm_id, task in list(self._tasks.items()):
            if not task.done():
                task.cancel()
                logger.info("[worker] Cancelled installation task for VM %d", vm_id)
        # Give tasks a moment to process cancellation
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()
        logger.info("[worker] All installation tasks cancelled")


# ---------------------------------------------------------------------------
# Global singleton — imported by main.py and provisioning_service.py
# ---------------------------------------------------------------------------
installation_worker = InstallationWorkerRegistry()
