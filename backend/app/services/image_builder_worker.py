"""
P6.3 — Image Builder Background Worker Registry & Startup Recovery.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Dict, Optional

from app.core.database import SessionLocal
from app.core.logging import logger
from app.drivers.base import BaseHypervisorDriver
from app.models.domain import ImageBuildStatus, ImageStatus, MachineImageBuildRequest
from app.models.orm import MachineImageBuildRecord, MachineImageRecord
from app.services.image_builder_service import ImageBuilderService, NON_TERMINAL_BUILD_STATUSES


class ImageBuilderWorkerRegistry:
    """Manages active image build asyncio tasks and safe startup recovery."""

    def __init__(self):
        self._tasks: Dict[int, asyncio.Task] = {}
        self._service: Optional[ImageBuilderService] = None

    def set_driver(self, driver: BaseHypervisorDriver) -> None:
        self._service = ImageBuilderService(driver=driver)

    def has_driver(self) -> bool:
        return self._service is not None

    def is_running(self, build_id: int) -> bool:
        task = self._tasks.get(build_id)
        return task is not None and not task.done()

    def submit_build(
        self,
        build_id: int,
        req: MachineImageBuildRequest,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> bool:
        if self._service is None:
            raise RuntimeError("ImageBuilderWorkerRegistry driver is not initialized.")
        from app.services.worker_runtime import assert_image_builder_runtime_ready
        assert_image_builder_runtime_ready()
        if self.is_running(build_id):
            return False

        task = asyncio.create_task(
            self._service.run_build(build_id, req, user_id=user_id, client_ip=client_ip),
            name=f"image-build-{build_id}",
        )
        self._tasks[build_id] = task

        def _on_done(t: asyncio.Task, _id: int = build_id) -> None:
            self._tasks.pop(_id, None)
            if t.cancelled():
                logger.info("[image-worker] Build %d cancelled", _id)
            elif t.exception():
                logger.error("[image-worker] Build %d raised: %s", _id, t.exception())

        task.add_done_callback(_on_done)
        return True

    async def cancel_build(self, build_id: int) -> bool:
        task = self._tasks.get(build_id)
        if task and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            return True
        return False

    async def recover_pending_builds(self) -> None:
        """
        Called on startup: marks any interrupted non-terminal builds as FAILED
        and cleans up only VWS-owned temporary builder/validation VMs recorded
        on the persisted build record.
        """
        db = SessionLocal()
        try:
            interrupted = (
                db.query(MachineImageBuildRecord)
                .filter(MachineImageBuildRecord.status.in_(list(NON_TERMINAL_BUILD_STATUSES)))
                .all()
            )
            if not interrupted:
                logger.info("[image-worker] No interrupted image builds to recover on startup")
                return

            logger.warning("[image-worker] Recovering %d interrupted image build(s)", len(interrupted))
            for build in interrupted:
                build.status = ImageBuildStatus.FAILED.value
                build.phase_detail = "Interrupted by backend restart"
                build.error_message = "Image build was interrupted by a backend restart before completion."
                build.completed_at = datetime.now(timezone.utc)
                if build.image_id:
                    img = db.query(MachineImageRecord).filter_by(id=build.image_id).first()
                    if img and img.status not in (ImageStatus.AVAILABLE.value, ImageStatus.DELETING.value):
                        img.status = ImageStatus.FAILED.value
                db.commit()

                if self._service:
                    await self._service._cleanup_owned_vm_resources(
                        db,
                        vm_id=None,
                        vmx_path_str=build.validation_vmx_path,
                        label="validation-vm",
                    )
                    await self._service._cleanup_owned_vm_resources(
                        db,
                        vm_id=build.builder_vm_id,
                        vmx_path_str=build.builder_vmx_path,
                        label="builder-vm",
                    )
        except Exception as exc:
            logger.warning("[image-worker] Error recovering interrupted image builds: %s", exc)
        finally:
            db.close()

    async def cancel_all(self) -> None:
        if not self._tasks:
            return
        for build_id, task in list(self._tasks.items()):
            if not task.done():
                task.cancel()
                logger.info("[image-worker] Cancelled build task %d", build_id)
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()


image_builder_worker = ImageBuilderWorkerRegistry()
