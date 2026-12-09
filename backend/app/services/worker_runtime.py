"""
P6.3.8 — Shared Worker Runtime Initialization, Recovery & Shutdown.
Provides a single idempotent initialization path used by both FastAPI lifespan
and standalone builder/runner scripts so global worker registries are always
wired to the same driver and orchestrator.
"""

from __future__ import annotations

from typing import Optional

from app.core.logging import logger
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmware_workstation import VMwareWorkstationDriver
from app.services.image_builder_worker import image_builder_worker
from app.services.installation_orchestrator import InstallationOrchestrator
from app.services.installation_worker import installation_worker


def initialize_worker_runtime(
    driver: Optional[BaseHypervisorDriver] = None,
    *,
    force: bool = False,
) -> BaseHypervisorDriver:
    """
    Idempotently initialize both global worker registries (`installation_worker`
    and `image_builder_worker`) using a single shared hypervisor driver instance.
    """
    already_orchestrator = installation_worker.has_orchestrator()
    already_builder = image_builder_worker.has_driver()

    if not force and already_orchestrator and already_builder:
        logger.debug("[runtime] Worker registries already initialized; skipping duplicate initialization.")
        existing_orch = installation_worker.get_orchestrator()
        return existing_orch._driver if existing_orch is not None else (driver or VMwareWorkstationDriver())

    resolved_driver = driver
    if resolved_driver is None:
        if not force and already_orchestrator:
            existing_orch = installation_worker.get_orchestrator()
            if existing_orch is not None:
                resolved_driver = existing_orch._driver
        elif not force and already_builder and image_builder_worker._service is not None:
            resolved_driver = image_builder_worker._service._driver
        if resolved_driver is None:
            resolved_driver = VMwareWorkstationDriver()

    if force or not already_orchestrator:
        installation_worker.set_orchestrator(InstallationOrchestrator(driver=resolved_driver))

    if force or not already_builder:
        image_builder_worker.set_driver(resolved_driver)

    logger.info("[runtime] Worker registries initialized (shared driver=%s)", type(resolved_driver).__name__)
    return resolved_driver


def assert_image_builder_runtime_ready() -> None:
    """Fail fast if the global installation worker has no orchestrator configured."""
    if not installation_worker.has_orchestrator():
        raise RuntimeError(
            "InstallationWorkerRegistry orchestrator is not initialized. "
            "Call initialize_worker_runtime() during startup before running image builds."
        )


async def recover_worker_runtime() -> None:
    """Run startup recovery for interrupted installations and image builds."""
    await installation_worker.recover_pending_installations()
    await image_builder_worker.recover_pending_builds()


async def shutdown_worker_runtime() -> None:
    """Cancel all active image build and installation worker tasks cleanly."""
    await image_builder_worker.cancel_all()
    await installation_worker.cancel_all()
