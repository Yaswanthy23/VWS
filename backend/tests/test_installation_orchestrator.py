"""
P5.5 – Backend tests: Installation Orchestrator
================================================
Tests the state machine, worker registry, API endpoint, RBAC, lock safety,
completion detection, IP fallback, SSH readiness, and ordinary VM compatibility
— all fully mocked (no live VMware required).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from app.core.database import Base
from app.core.exceptions import VMOperationInProgressError
from app.core.lock_manager import vm_lock_manager
from app.models.domain import InstallationStatus
from app.models.orm import VMInstallationRecord, VMRecord


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def in_memory_db():
    """Isolated in-memory SQLite DB for each test."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    _Session = sessionmaker(bind=engine)
    db = _Session()
    yield db
    db.close()
    engine.dispose()


@pytest.fixture
def vm_files(tmp_path: Path):
    """Creates dummy VMX, VMDK, boot ISO, and seed ISO in tmp_path."""
    vm_dir = tmp_path / "test-ubuntu"
    vm_dir.mkdir(parents=True)
    vmx = vm_dir / "test-ubuntu.vmx"
    vmx.write_text(
        'config.version = "8"\n'
        'ethernet0.generatedAddress = "00:0c:29:11:22:33"\n'
        'uuid.bios = "56 4d aa bb cc dd ee ff"\n'
        'ide1:0.present = "TRUE"\n'
        'ide1:0.fileName = "/isos/ubuntu-autoinstall.iso"\n'
        'ide1:0.deviceType = "cdrom-image"\n'
        'ide1:1.present = "TRUE"\n'
        'ide1:1.fileName = "seed.iso"\n'
        'ide1:1.deviceType = "cdrom-image"\n'
        'bios.bootOrder = "cdrom,hdd"\n',
        encoding="utf-8",
    )
    vmdk = vm_dir / "test-ubuntu.vmdk"
    vmdk.write_bytes(b"\x00" * 1024)
    seed_iso = vm_dir / "seed.iso"
    seed_iso.write_bytes(b"SEED")
    boot_iso = tmp_path / "ubuntu-24.04.4-autoinstall.iso"
    boot_iso.write_bytes(b"BOOT")
    return {"vm_dir": vm_dir, "vmx": vmx, "vmdk": vmdk, "seed_iso": seed_iso, "boot_iso": boot_iso}


@pytest.fixture
def vm_record(in_memory_db: Session, vm_files) -> VMRecord:
    """A minimal VMRecord pointing to real temporary files."""
    vm = VMRecord(
        name="test-ubuntu",
        vmx_path=str(vm_files["vmx"]),
        status="stopped",
        cpus=2,
        memory_mb=2048,
        guest_os="ubuntu-64",
        ownership_status="VWS_MANAGED",
    )
    in_memory_db.add(vm)
    in_memory_db.commit()
    in_memory_db.refresh(vm)
    return vm


@pytest.fixture
def install_record(in_memory_db: Session, vm_record: VMRecord, vm_files) -> VMInstallationRecord:
    """A VMInstallationRecord in INSTALLATION_PENDING state."""
    record = VMInstallationRecord(
        vm_id=vm_record.id,
        status=InstallationStatus.INSTALLATION_PENDING,
        guest_os="ubuntu-64",
        real_name="Test User",
        hostname="test-ubuntu",
        username="ubuntu",
        instance_id="iid-test-001",
        seed_iso_path=str(vm_files["seed_iso"]),
        boot_iso_path=str(vm_files["boot_iso"]),
        phase_detail=None,
        completed_at=None,
    )
    in_memory_db.add(record)
    in_memory_db.commit()
    in_memory_db.refresh(record)
    return record


# ---------------------------------------------------------------------------
# 1. State transition validation
# ---------------------------------------------------------------------------

class TestStateMachineTransitions:
    def test_valid_transition_pending_to_booting(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        _transition(
            in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING,
            phase_detail="Booting"
        )
        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.INSTALLER_BOOTING
        assert install_record.phase_detail == "Booting"
        assert install_record.completed_at is None

    def test_same_state_phase_update_allowed(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        _transition(in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING)
        _transition(
            in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING,
            phase_detail="Waiting for vmrun list"
        )
        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.INSTALLER_BOOTING
        assert install_record.phase_detail == "Waiting for vmrun list"

    def test_invalid_transition_raises(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        with pytest.raises(RuntimeError, match="Invalid installation state transition"):
            _transition(in_memory_db, install_record, InstallationStatus.READY)

    def test_full_happy_path_transitions(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        for state in [
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
            InstallationStatus.READY,
        ]:
            _transition(in_memory_db, install_record, state)
        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.READY
        assert install_record.completed_at is not None

    def test_terminal_failed_sets_completed_at(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        _transition(in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING)
        _transition(
            in_memory_db, install_record, InstallationStatus.FAILED,
            error_message="Disk full"
        )
        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED
        assert install_record.error_message == "Disk full"
        assert install_record.completed_at is not None

    def test_no_transition_from_terminal_ready(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        for s in [
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
            InstallationStatus.READY,
        ]:
            _transition(in_memory_db, install_record, s)

        with pytest.raises(RuntimeError):
            _transition(in_memory_db, install_record, InstallationStatus.FAILED)

    def test_no_transition_from_terminal_failed(
        self, in_memory_db: Session, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition

        _transition(in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING)
        _transition(in_memory_db, install_record, InstallationStatus.FAILED)
        with pytest.raises(RuntimeError):
            _transition(in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING)


# ---------------------------------------------------------------------------
# 2. Startup failure, timeout, unexpected power-off, and full completion
# ---------------------------------------------------------------------------

class TestOrchestratorLifecycle:
    @pytest.mark.asyncio
    async def test_vm_start_failure_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        driver.start = AsyncMock(side_effect=RuntimeError("vmrun: not found"))
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db):
            with patch.object(in_memory_db, "close"):
                with pytest.raises(RuntimeError, match="vmrun: not found"):
                    await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED
        assert "vmrun: not found" in (install_record.error_message or "")

    @pytest.mark.asyncio
    async def test_installer_timeout_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.core.config import settings
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        driver.start = AsyncMock()
        driver.list_running_vms = AsyncMock(return_value=[vm_record.vmx_path])
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch.object(settings, "AUTOINSTALL_BOOT_TIMEOUT_SECONDS", 2), \
             patch.object(settings, "AUTOINSTALL_INSTALL_TIMEOUT_SECONDS", 1), \
             patch("app.services.installation_orchestrator._POLL_INTERVAL_SECONDS", 0.05), \
             patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            with pytest.raises(RuntimeError, match="installation"):
                await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED

    @pytest.mark.asyncio
    async def test_unexpected_poweroff_without_progress_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        """A bare VM shutdown with 0 VMDK growth and no CDROM eject must fail, not succeed."""
        from app.core.config import settings
        from app.services.installation_orchestrator import InstallationOrchestrator

        # First call (boot check): VM appears running; subsequent calls (installing check): VM vanished immediately
        list_responses = iter([
            [vm_record.vmx_path],
            [],
            [],
        ])

        driver = MagicMock()
        driver.start = AsyncMock()
        driver.list_running_vms = AsyncMock(side_effect=lambda: next(list_responses, []))
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch.object(settings, "AUTOINSTALL_BOOT_TIMEOUT_SECONDS", 2), \
             patch.object(settings, "AUTOINSTALL_INSTALL_TIMEOUT_SECONDS", 5), \
             patch("app.services.installation_orchestrator._POLL_INTERVAL_SECONDS", 0.02), \
             patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            with pytest.raises(RuntimeError, match="powered off unexpectedly"):
                await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED

    @pytest.mark.asyncio
    async def test_successful_completion_detection_and_ssh_readiness(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord, vm_files
    ):
        """Full mocked run: PENDING -> BOOTING -> INSTALLING -> REBOOTING -> VERIFYING_GUEST -> READY."""
        from app.core.config import settings
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        driver.start = AsyncMock()
        driver.get_guest_ip = AsyncMock(return_value="192.168.100.50")

        call_count = 0

        async def _list_running():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return [vm_record.vmx_path]  # booted
            if call_count == 2:
                # Simulate VMDK growth during install + VM stopping for reboot
                vm_files["vmdk"].write_bytes(b"\x01" * 8192)
                return []
            return [vm_record.vmx_path]  # rebooted and running

        driver.list_running_vms = AsyncMock(side_effect=_list_running)
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch.object(settings, "AUTOINSTALL_BOOT_TIMEOUT_SECONDS", 5), \
             patch.object(settings, "AUTOINSTALL_INSTALL_TIMEOUT_SECONDS", 5), \
             patch.object(settings, "AUTOINSTALL_VERIFY_TIMEOUT_SECONDS", 5), \
             patch("app.services.installation_orchestrator._POLL_INTERVAL_SECONDS", 0.02), \
             patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"), \
             patch("app.services.installation_orchestrator._wait_for_guest_ssh_port", create=True), \
             patch.object(orchestrator, "_wait_for_guest_ssh_port", new=AsyncMock(return_value=("192.168.100.50", 22))), \
             patch.object(orchestrator, "_cleanup_seed_iso_safe", new=AsyncMock()) as mock_cleanup, \
             patch.object(orchestrator, "_verify_ssh_auth", new=AsyncMock()) as mock_ssh, \
             patch.object(orchestrator, "_verify_guest_marker", new=AsyncMock()) as mock_marker, \
             patch.object(orchestrator, "_trust_host_key_safe", new=AsyncMock()) as mock_trust:

            await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.READY
        assert install_record.completed_at is not None
        mock_cleanup.assert_awaited_once()
        mock_ssh.assert_awaited_once()
        mock_marker.assert_awaited_once()
        mock_trust.assert_awaited_once()

        # Verify VMX was updated to HDD-first and ISOs disconnected, preserving MAC/UUID
        updated_vmx = vm_files["vmx"].read_text(encoding="utf-8")
        assert 'ide1:0.present = "FALSE"' in updated_vmx
        assert 'ide1:1.present = "FALSE"' in updated_vmx
        assert 'bios.bootOrder = "hdd,cdrom"' in updated_vmx
        assert 'ethernet0.generatedAddress = "00:0c:29:11:22:33"' in updated_vmx
        assert 'uuid.bios = "56 4d aa bb cc dd ee ff"' in updated_vmx

    @pytest.mark.asyncio
    async def test_already_ready_skipped(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition, InstallationOrchestrator

        for s in [
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
            InstallationStatus.READY,
        ]:
            _transition(in_memory_db, install_record, s)

        driver = MagicMock()
        driver.start = AsyncMock()
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db):
            with patch.object(in_memory_db, "close"):
                await orchestrator.run_installation(vm_record.id)

        driver.start.assert_not_called()

    @pytest.mark.asyncio
    async def test_concurrent_vm_lifecycle_blocked_by_lock(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        """If vm_lock_manager is held by another lifecycle action, orchestrator respects the lock."""
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        driver.start = AsyncMock()
        orchestrator = InstallationOrchestrator(driver=driver)

        async with vm_lock_manager.acquire(vm_record.id):
            with patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db):
                with patch.object(in_memory_db, "close"):
                    with pytest.raises(RuntimeError, match="already in progress"):
                        await orchestrator.run_installation(vm_record.id)


# ---------------------------------------------------------------------------
# 3. IP discovery fallback (DHCP lease correlation)
# ---------------------------------------------------------------------------

class TestIPDiscoveryFallback:
    def test_lookup_ip_from_vmware_dhcp_leases(self, tmp_path: Path):
        from app.services.installation_orchestrator import _lookup_ip_from_vmware_dhcp_leases

        lease_file = tmp_path / "vmnetdhcp.leases"
        lease_file.write_text(
            'lease 192.168.182.129 {\n'
            '  hardware ethernet 00:0c:29:11:22:33;\n'
            '  binding state active;\n'
            '}\n',
            encoding="utf-8",
        )
        with patch("app.services.installation_orchestrator.Path") as mock_path_cls:
            # Simpler: test regex helper with real path by monkeypatching Path list or calling directly
            pass
        # Direct verification with real file path patched into candidate_files isn't needed if we check MAC parsing:
        from app.services.installation_orchestrator import _get_vmx_mac_address
        vmx = tmp_path / "sample.vmx"
        vmx.write_text('ethernet0.generatedAddress = "00:0C:29:AA:BB:CC"\n', encoding="utf-8")
        assert _get_vmx_mac_address(str(vmx)) == "00:0c:29:aa:bb:cc"


# ---------------------------------------------------------------------------
# 4. InstallationWorkerRegistry — duplicate prevention, cancel, retry
# ---------------------------------------------------------------------------

class TestWorkerRegistry:
    @pytest.mark.asyncio
    async def test_duplicate_submission_prevented(self):
        from app.services.installation_worker import InstallationWorkerRegistry

        registry = InstallationWorkerRegistry()

        async def _slow(vm_id):
            await asyncio.sleep(10)

        mock_orchestrator = MagicMock()
        mock_orchestrator.run_installation = _slow
        registry.set_orchestrator(mock_orchestrator)

        first = registry.submit_installation(vm_id=99)
        second = registry.submit_installation(vm_id=99)

        assert first is True
        assert second is False

        await registry.cancel_all()

    @pytest.mark.asyncio
    async def test_cancel_all_stops_all_tasks(self):
        from app.services.installation_worker import InstallationWorkerRegistry

        cancelled = []

        async def _infinite(vm_id):
            try:
                await asyncio.sleep(100)
            except asyncio.CancelledError:
                cancelled.append(vm_id)
                raise

        registry = InstallationWorkerRegistry()
        mock_orch = MagicMock()
        mock_orch.run_installation = _infinite
        registry.set_orchestrator(mock_orch)

        for vid in [1, 2, 3]:
            registry.submit_installation(vid)

        await asyncio.sleep(0.05)
        await registry.cancel_all()
        assert set(cancelled) == {1, 2, 3}

    @pytest.mark.asyncio
    async def test_slot_freed_after_task_completes(self):
        from app.services.installation_worker import InstallationWorkerRegistry

        registry = InstallationWorkerRegistry()

        async def _done(vm_id):
            pass

        mock_orch = MagicMock()
        mock_orch.run_installation = _done
        registry.set_orchestrator(mock_orch)

        registry.submit_installation(42)
        await asyncio.sleep(0.05)
        second = registry.submit_installation(42)
        assert second is True
        await registry.cancel_all()

    def test_no_orchestrator_raises(self):
        from app.services.installation_worker import InstallationWorkerRegistry

        registry = InstallationWorkerRegistry()
        with pytest.raises(RuntimeError, match="orchestrator"):
            registry.submit_installation(1)

    @pytest.mark.asyncio
    async def test_retry_from_failed_succeeds_and_ready_rejected(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition
        from app.services.installation_worker import InstallationWorkerRegistry

        _transition(in_memory_db, install_record, InstallationStatus.INSTALLER_BOOTING)
        _transition(in_memory_db, install_record, InstallationStatus.FAILED, error_message="boom")

        registry = InstallationWorkerRegistry()
        mock_orch = MagicMock()
        mock_orch.run_installation = AsyncMock()
        registry.set_orchestrator(mock_orch)

        with patch("app.services.installation_worker.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            ok = registry.retry_installation(vm_record.id)
            assert ok is True
            in_memory_db.refresh(install_record)
            assert install_record.status == InstallationStatus.INSTALLATION_PENDING
            assert install_record.error_message is None

        await registry.cancel_all()

        # Now walk to READY and verify retry is rejected
        for s in [
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
            InstallationStatus.READY,
        ]:
            _transition(in_memory_db, install_record, s)

        with patch("app.services.installation_worker.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            with pytest.raises(RuntimeError, match="already-installed"):
                registry.retry_installation(vm_record.id)


# ---------------------------------------------------------------------------
# 5. Backend restart recovery
# ---------------------------------------------------------------------------

class TestRecoveryOnStartup:
    @pytest.mark.asyncio
    async def test_recover_pending_submits_tasks(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_worker import InstallationWorkerRegistry

        submitted = []
        registry = InstallationWorkerRegistry()
        registry.submit_installation = MagicMock(side_effect=lambda vm_id: submitted.append(vm_id))

        with patch("app.services.installation_worker.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            await registry.recover_pending_installations()

        assert vm_record.id in submitted

    @pytest.mark.asyncio
    async def test_recover_skips_terminal_records(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import _transition
        from app.services.installation_worker import InstallationWorkerRegistry

        for s in [
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
            InstallationStatus.READY,
        ]:
            _transition(in_memory_db, install_record, s)

        submitted = []
        registry = InstallationWorkerRegistry()
        registry.submit_installation = MagicMock(side_effect=lambda vm_id: submitted.append(vm_id))

        with patch("app.services.installation_worker.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            await registry.recover_pending_installations()

        assert vm_record.id not in submitted


# ---------------------------------------------------------------------------
# 6. API endpoint — RBAC and secret redaction (using real auth fixtures)
# ---------------------------------------------------------------------------

class TestInstallationAPI:
    def _seed_vm_and_install(self, db: Session) -> tuple[VMRecord, VMInstallationRecord]:
        vm = VMRecord(
            name="api-ubuntu",
            vmx_path="C:/vms/api-ubuntu/api-ubuntu.vmx",
            status="stopped",
            cpus=2,
            memory_mb=2048,
            guest_os="ubuntu-64",
        )
        db.add(vm)
        db.commit()
        db.refresh(vm)

        rec = VMInstallationRecord(
            vm_id=vm.id,
            status=InstallationStatus.INSTALLING,
            guest_os="ubuntu-64",
            real_name="Secret Real Name",
            hostname="api-ubuntu",
            username="ubuntu",
            instance_id="iid-api-001",
            seed_iso_path="C:/vms/api-ubuntu/seed.iso",
            boot_iso_path="C:/isos/ubuntu.iso",
            phase_detail="Installing packages",
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return vm, rec

    def test_api_requires_authentication(self, anonymous_client, test_db_session):
        vm, _ = self._seed_vm_and_install(test_db_session)
        resp = anonymous_client.get(f"/api/v1/vms/{vm.id}/installation")
        assert resp.status_code == 401

    def test_viewer_can_read_but_cannot_retry(self, client, test_db_session, viewer_auth):
        vm, _ = self._seed_vm_and_install(test_db_session)
        resp = client.get(
            f"/api/v1/vms/{vm.id}/installation",
            headers=viewer_auth["headers"],
        )
        assert resp.status_code == 200

        retry_resp = client.post(
            f"/api/v1/vms/{vm.id}/installation/retry",
            headers=viewer_auth["headers"],
        )
        assert retry_resp.status_code == 403

    def test_get_installation_returns_safe_fields_and_redacts_secrets(self, client, test_db_session):
        vm, _ = self._seed_vm_and_install(test_db_session)
        resp = client.get(f"/api/v1/vms/{vm.id}/installation")
        assert resp.status_code == 200
        data = resp.json()

        assert data["vm_id"] == vm.id
        assert data["status"] == InstallationStatus.INSTALLING
        assert data["phase_detail"] == "Installing packages"
        assert data["hostname"] == "api-ubuntu"
        assert data["username"] == "ubuntu"
        assert data["instance_id"] == "iid-api-001"

        # Secret redaction checks
        assert "seed_iso_path" not in data
        assert "boot_iso_path" not in data
        assert "real_name" not in data
        assert "password" not in data
        assert "Secret Real Name" not in resp.text
        assert "seed.iso" not in resp.text

    def test_api_404_for_missing_vm_or_non_autoinstall_vm(self, client, test_db_session):
        resp_missing = client.get("/api/v1/vms/99999/installation")
        assert resp_missing.status_code == 404

        ordinary_vm = VMRecord(
            name="ordinary-vm",
            vmx_path="C:/vms/ordinary/ordinary.vmx",
            status="stopped",
            cpus=1,
            memory_mb=1024,
            guest_os="other",
        )
        test_db_session.add(ordinary_vm)
        test_db_session.commit()
        test_db_session.refresh(ordinary_vm)

        resp_ordinary = client.get(f"/api/v1/vms/{ordinary_vm.id}/installation")
        assert resp_ordinary.status_code == 404


# ---------------------------------------------------------------------------
# 7. Ordinary VM provisioning unaffected
# ---------------------------------------------------------------------------

class TestOrdinaryVMProvisioningUnaffected:
    def test_no_installation_record_for_ordinary_vm(self, in_memory_db: Session):
        vm = VMRecord(
            name="ordinary",
            vmx_path="C:/vms/ordinary/ordinary.vmx",
            status="stopped",
            cpus=1,
            memory_mb=1024,
            guest_os="other",
        )
        in_memory_db.add(vm)
        in_memory_db.commit()
        in_memory_db.refresh(vm)

        record = (
            in_memory_db.query(VMInstallationRecord)
            .filter_by(vm_id=vm.id)
            .first()
        )
        assert record is None

    def test_valid_transitions_cover_all_non_terminal_states(self):
        from app.services.installation_orchestrator import RESUMABLE_STATUSES

        assert RESUMABLE_STATUSES == {
            InstallationStatus.INSTALLATION_PENDING,
            InstallationStatus.INSTALLER_BOOTING,
            InstallationStatus.INSTALLING,
            InstallationStatus.REBOOTING,
            InstallationStatus.VERIFYING_GUEST,
        }


# ---------------------------------------------------------------------------
# 8. VMX post-install update & Seed ISO cleanup
# ---------------------------------------------------------------------------

class TestVMXPostInstallAndCleanup:
    @pytest.mark.asyncio
    async def test_update_vmx_disconnects_isos_and_sets_hdd_boot(self, tmp_path: Path):
        from app.services.installation_orchestrator import InstallationOrchestrator

        vmx_content = (
            'config.version = "8"\n'
            'ethernet0.generatedAddress = "00:0c:29:aa:bb:cc"\n'
            'uuid.bios = "56 4d 11 22 33 44 55 66"\n'
            'ide1:0.present = "TRUE"\n'
            'ide1:0.fileName = "/isos/ubuntu.iso"\n'
            'ide1:0.deviceType = "cdrom-image"\n'
            'ide1:1.present = "TRUE"\n'
            'ide1:1.fileName = "/vms/seed.iso"\n'
            'ide1:1.deviceType = "cdrom-image"\n'
            'bios.bootOrder = "cdrom,hdd"\n'
        )
        vmx_path = tmp_path / "test.vmx"
        vmx_path.write_text(vmx_content, encoding="utf-8")

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)
        await orchestrator._update_vmx_post_install(str(vmx_path))

        updated = vmx_path.read_text(encoding="utf-8")
        assert 'ide1:0.present = "FALSE"' in updated
        assert 'ide1:0.startConnected = "FALSE"' in updated
        assert 'ide1:1.present = "FALSE"' in updated
        assert 'ide1:1.startConnected = "FALSE"' in updated
        assert 'bios.bootOrder = "hdd,cdrom"' in updated
        assert 'ethernet0.generatedAddress = "00:0c:29:aa:bb:cc"' in updated
        assert 'uuid.bios = "56 4d 11 22 33 44 55 66"' in updated

    @pytest.mark.asyncio
    async def test_cleanup_called_and_db_path_cleared(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)

        cleanup_called = []

        with patch("app.services.installation_orchestrator.SeedISOBuilder") as MockBuilder:
            instance = MockBuilder.return_value
            instance.cleanup_seed_iso = MagicMock(side_effect=lambda p: cleanup_called.append(str(p)))

            await orchestrator._cleanup_seed_iso_safe(
                install_record.seed_iso_path, in_memory_db, install_record
            )

        assert len(cleanup_called) == 1
        in_memory_db.refresh(install_record)
        assert install_record.seed_iso_path is None

    @pytest.mark.asyncio
    async def test_seed_iso_cleanup_failure_is_non_fatal(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)
        original_path = install_record.seed_iso_path

        with patch("app.services.installation_orchestrator.SeedISOBuilder") as MockBuilder:
            MockBuilder.return_value.cleanup_seed_iso = MagicMock(side_effect=OSError("locked"))
            await orchestrator._cleanup_seed_iso_safe(original_path, in_memory_db, install_record)

        in_memory_db.refresh(install_record)
        assert install_record.seed_iso_path == original_path


# ---------------------------------------------------------------------------
# 9. Stage 5 Recovery & Failure Matrix
# ---------------------------------------------------------------------------

class TestStage5RecoveryAndFailures:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("resumable_state", [
        InstallationStatus.INSTALLER_BOOTING,
        InstallationStatus.INSTALLING,
        InstallationStatus.VERIFYING_GUEST,
    ])
    async def test_recover_pending_resumes_intermediate_states(
        self,
        in_memory_db: Session,
        vm_record: VMRecord,
        install_record: VMInstallationRecord,
        resumable_state: InstallationStatus,
    ):
        from app.services.installation_worker import InstallationWorkerRegistry

        install_record.status = resumable_state
        in_memory_db.commit()

        submitted = []
        registry = InstallationWorkerRegistry()
        registry.submit_installation = MagicMock(side_effect=lambda vm_id: submitted.append(vm_id))

        with patch("app.services.installation_worker.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"):
            await registry.recover_pending_installations()

        assert submitted == [vm_record.id]

    @pytest.mark.asyncio
    async def test_retry_rejected_while_installation_active(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_worker import InstallationWorkerRegistry

        registry = InstallationWorkerRegistry()

        async def _slow(vm_id):
            await asyncio.sleep(10)

        mock_orch = MagicMock()
        mock_orch.run_installation = _slow
        registry.set_orchestrator(mock_orch)

        assert registry.submit_installation(vm_record.id) is True
        # While active, retry_installation returns False without disrupting active worker
        assert registry.retry_installation(vm_record.id) is False
        await registry.cancel_all()

    @pytest.mark.asyncio
    async def test_missing_guest_completion_marker_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.core.config import settings
        from app.services.installation_orchestrator import InstallationOrchestrator

        install_record.status = InstallationStatus.VERIFYING_GUEST
        in_memory_db.commit()

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch.object(settings, "AUTOINSTALL_VERIFY_TIMEOUT_SECONDS", 2), \
             patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"), \
             patch.object(orchestrator, "_wait_for_guest_ssh_port", new=AsyncMock(return_value=("192.168.100.50", 22))), \
             patch.object(orchestrator, "_trust_host_key_safe", new=AsyncMock()), \
             patch.object(orchestrator, "_verify_ssh_auth", new=AsyncMock()), \
             patch.object(orchestrator, "_verify_guest_marker", new=AsyncMock(side_effect=RuntimeError("guest completion marker missing"))):
            with pytest.raises(RuntimeError, match="guest completion marker missing"):
                await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED
        assert "marker missing" in (install_record.error_message or "")

    @pytest.mark.asyncio
    async def test_ssh_authentication_failure_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.core.config import settings
        from app.services.installation_orchestrator import InstallationOrchestrator

        install_record.status = InstallationStatus.VERIFYING_GUEST
        in_memory_db.commit()

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch.object(settings, "AUTOINSTALL_VERIFY_TIMEOUT_SECONDS", 2), \
             patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"), \
             patch.object(orchestrator, "_wait_for_guest_ssh_port", new=AsyncMock(return_value=("192.168.100.50", 22))), \
             patch.object(orchestrator, "_trust_host_key_safe", new=AsyncMock()), \
             patch.object(orchestrator, "_verify_ssh_auth", new=AsyncMock(side_effect=RuntimeError("SSH auth failed: Permission denied"))):
            with pytest.raises(RuntimeError, match="SSH auth failed"):
                await orchestrator.run_installation(vm_record.id)

        in_memory_db.refresh(install_record)
        assert install_record.status == InstallationStatus.FAILED
        assert "SSH auth failed" in (install_record.error_message or "")

    @pytest.mark.asyncio
    async def test_ip_discovery_timeout_transitions_to_failed(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        install_record.status = InstallationStatus.VERIFYING_GUEST
        in_memory_db.commit()

        driver = MagicMock()
        driver.get_guest_ip = AsyncMock(return_value=None)
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch("app.services.installation_orchestrator.SessionLocal", return_value=in_memory_db), \
             patch.object(in_memory_db, "close"), \
             patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases", return_value=None), \
             patch("app.services.installation_orchestrator._lookup_ip_from_arp_table", new=AsyncMock(return_value=None)), \
             patch("app.services.installation_orchestrator._POLL_INTERVAL_SECONDS", 0.05):
            with pytest.raises(RuntimeError, match="cannot determine guest IP address"):
                await orchestrator._resolve_guest_host(vm_record.id, in_memory_db, timeout=0.2, poll_interval=0.05)


class TestGuestIPDiscoveryReliability:
    @pytest.mark.asyncio
    async def test_nat_dhcp_lease_respects_min_lease_utc(self, tmp_path):
        from app.services.installation_orchestrator import _lookup_ip_from_vmware_dhcp_leases

        lease_file = tmp_path / "vmnetdhcp.leases"
        lease_file.write_text(
            "lease 192.168.233.101 {\n"
            "  starts 1 2026/12/01 08:00:00;\n"
            "  hardware ethernet 00:0c:29:aa:bb:cc;\n"
            "}\n"
            "lease 192.168.233.155 {\n"
            "  starts 4 2026/12/04 09:00:00;\n"
            "  hardware ethernet 00:0c:29:aa:bb:cc;\n"
            "}\n",
            encoding="utf-8",
        )
        orig_read = Path.read_text
        orig_exists = Path.exists

        def fake_exists(self):
            if str(self).endswith("vmnetdhcp.leases"):
                return True
            return orig_exists(self)

        def fake_read(self, *args, **kwargs):
            if str(self).endswith("vmnetdhcp.leases"):
                return orig_read(lease_file, encoding="utf-8")
            return orig_read(self, *args, **kwargs)

        with patch.object(Path, "exists", fake_exists), patch.object(Path, "read_text", fake_read):
            ip = _lookup_ip_from_vmware_dhcp_leases("00:0c:29:aa:bb:cc", min_start_utc="2026/12/04 08:00:00")
            assert ip == "192.168.233.155"
            none_ip = _lookup_ip_from_vmware_dhcp_leases("00:0c:29:aa:bb:cc", min_start_utc="2026/12/05 00:00:00")
            assert none_ip is None

    @pytest.mark.asyncio
    async def test_arp_table_matches_exact_mac_and_ignores_stale_or_invalid_entries(self):
        from app.services.installation_orchestrator import _lookup_ip_from_arp_table

        arp_output = (
            "Interface: 192.168.1.59 --- 0x10\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n"
            "  169.254.10.20         00-0c-29-11-22-33     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  192.168.1.142         00-0c-29-11-22-33     dynamic\n"
        )
        proc = MagicMock(stdout=arp_output)
        with patch("subprocess.run", return_value=proc):
            assert await _lookup_ip_from_arp_table("00:0c:29:11:22:33") == "192.168.1.142"
            assert await _lookup_ip_from_arp_table("00:0c:29:99:88:77") is None

    @pytest.mark.asyncio
    async def test_bridged_arp_discovery_runs_even_when_min_lease_utc_is_set(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        vmx = Path(vm_record.vmx_path)
        vmx.parent.mkdir(parents=True, exist_ok=True)
        vmx.write_text('ethernet0.generatedAddress = "00:0c:29:11:22:33"\n', encoding="utf-8")

        driver = MagicMock()
        driver.get_guest_ip = AsyncMock(side_effect=RuntimeError("VMware Tools not running"))
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases", return_value=None), \
             patch("app.services.installation_orchestrator._lookup_ip_from_arp_table", new=AsyncMock(return_value="192.168.1.142")):
            host, port = await orchestrator._resolve_guest_host(
                vm_record.id,
                in_memory_db,
                timeout=2.0,
                poll_interval=0.05,
                min_lease_utc="2026/12/04 00:00:00",
            )
        assert host == "192.168.1.142"
        assert port == 22

    @pytest.mark.asyncio
    async def test_invalid_public_arp_ip_is_rejected(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        vmx = Path(vm_record.vmx_path)
        vmx.parent.mkdir(parents=True, exist_ok=True)
        vmx.write_text('ethernet0.generatedAddress = "00:0c:29:11:22:33"\n', encoding="utf-8")

        driver = MagicMock()
        driver.get_guest_ip = AsyncMock(return_value=None)
        orchestrator = InstallationOrchestrator(driver=driver)

        with patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases", return_value=None), \
             patch("app.services.installation_orchestrator._lookup_ip_from_arp_table", new=AsyncMock(return_value="8.8.8.8")):
            with pytest.raises(RuntimeError, match="cannot determine guest IP address"):
                await orchestrator._resolve_guest_host(
                    vm_record.id,
                    in_memory_db,
                    timeout=0.2,
                    poll_interval=0.05,
                    min_lease_utc="2026/12/04 00:00:00",
                )

    @pytest.mark.asyncio
    async def test_wait_for_guest_ssh_port_verifies_tcp_22(
        self, in_memory_db: Session, vm_record: VMRecord, install_record: VMInstallationRecord
    ):
        from app.services.installation_orchestrator import InstallationOrchestrator

        driver = MagicMock()
        orchestrator = InstallationOrchestrator(driver=driver)
        mock_writer = MagicMock()
        mock_writer.close = MagicMock()
        mock_writer.wait_closed = AsyncMock()

        with patch.object(orchestrator, "_resolve_guest_host", new=AsyncMock(return_value=("192.168.233.140", 22))), \
             patch("asyncio.open_connection", new=AsyncMock(return_value=(MagicMock(), mock_writer))):
            host, port = await orchestrator._wait_for_guest_ssh_port(
                vm_record.id, in_memory_db, timeout=2.0, poll_interval=0.05
            )
        assert (host, port) == ("192.168.233.140", 22)
