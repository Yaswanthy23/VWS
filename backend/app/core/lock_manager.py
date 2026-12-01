import asyncio
from contextlib import asynccontextmanager
from typing import Dict
from app.core.exceptions import VMOperationInProgressError


class VMOperationLockManager:
    """
    In-memory per-VM asyncio lock manager.

    ARCHITECTURAL NOTE:
    This lock manager is designed strictly for a single-worker ASGI deployment
    (e.g., Uvicorn running with a single worker process: --workers 1).
    These in-memory asyncio locks DO NOT synchronize across multiple OS processes
    or multiple backend worker instances.
    """

    def __init__(self):
        self._locks: Dict[int, asyncio.Lock] = {}
        self._meta_lock = asyncio.Lock()

    async def _get_vm_lock(self, vm_id: int) -> asyncio.Lock:
        async with self._meta_lock:
            if vm_id not in self._locks:
                self._locks[vm_id] = asyncio.Lock()
            return self._locks[vm_id]

    @asynccontextmanager
    async def acquire(self, vm_id: int):
        """
        Atomically attempts to acquire the lock for the given VM ID.
        Raises VMOperationInProgressError immediately if the VM is busy.
        Guarantees that the lock is released in a finally block upon completion.
        """
        lock = await self._get_vm_lock(vm_id)

        # Check if already locked before attempting to acquire
        if lock.locked():
            raise VMOperationInProgressError(
                f"Another lifecycle operation is already in progress for VM {vm_id}."
            )

        # Acquire lock
        await lock.acquire()
        try:
            yield
        finally:
            lock.release()


# Global lock manager instance for the single-worker backend
vm_lock_manager = VMOperationLockManager()
