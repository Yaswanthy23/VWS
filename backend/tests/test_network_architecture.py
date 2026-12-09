"""
P6.3.11 — Independent Network Configuration Architecture Tests.
Verifies all four (Provisioning Source x Network Mode) combinations,
VMX adapter isolation, invalid mode rejection, NAT vs Bridged IP discovery
routing, and Golden Image network independence.
"""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import init_db
from app.drivers.vmx_generator import (
    SUPPORTED_NETWORK_TYPES,
    VMXValidationError,
    generate_vmx_content,
    update_vmx_boot_and_media,
)
from app.models.domain import (
    AutoinstallProvisionConfig,
    NetworkMode,
    ProvisionVMRequest,
)
from app.models.orm import AuditLogRecord, MachineImageRecord, VMRecord
from app.services.installation_orchestrator import InstallationOrchestrator
from app.services.provisioning_service import VMProvisioningService


def _setup_test_db(tmp_path: Path):
    db_file = tmp_path / "net_arch.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


class TestFourCombinationNetworkArchitecture:
    @pytest.mark.parametrize("network_mode", [NetworkMode.NAT, NetworkMode.BRIDGED])
    @pytest.mark.asyncio
    async def test_iso_provisioning_nat_and_bridged_preserve_network_mode(self, tmp_path, monkeypatch, network_mode):
        TestSession = _setup_test_db(tmp_path)
        vm_root = tmp_path / "vms_storage"
        iso_root = tmp_path / "isos"
        vm_root.mkdir()
        iso_root.mkdir()
        fake_iso = iso_root / "ubuntu-24.04.4-live-server-amd64.iso"
        fake_iso.write_bytes(b"ISO9660")

        monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [vm_root])
        monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_root])

        mock_driver = MagicMock()
        mock_driver.create_disk = AsyncMock()
        mock_driver.start = AsyncMock()
        mock_driver.get_host_resources = AsyncMock(
            return_value={"total_cpu_threads": 8, "total_memory_mb": 16384, "free_disk_gb": 100.0}
        )

        db = TestSession()
        svc = VMProvisioningService(driver=mock_driver)
        req = ProvisionVMRequest(
            name=f"iso-{network_mode.value}-vm",
            guest_os="ubuntu-64",
            storage_directory=str(vm_root),
            cpus=2,
            memory_mb=2048,
            disk_gb=20,
            network_mode=network_mode,
            iso_path=str(fake_iso),
            start_after_creation=False,
            autoinstall=AutoinstallProvisionConfig(
                enabled=True,
                real_name="Test User",
                hostname=f"iso-{network_mode.value}",
                username="testuser",
                password="StrongPassword123!",
            ),
        )
        with patch(
            "app.services.provisioning_service.AutoinstallBootISOPreparer.prepare_autoinstall_iso",
            return_value=fake_iso,
        ):
            res = await svc.provision_vm(db=db, req=req, user_id="1", client_ip="127.0.0.1")

        vmx_path = Path(res.vm.vmx_path)
        vmx_text = vmx_path.read_text(encoding="utf-8")
        assert f'ethernet0.connectionType = "{network_mode.value}"' in vmx_text
        assert vmx_text.count("ethernet0.present") == 1
        assert "ethernet1." not in vmx_text
        assert "ethernet0.vnet" not in vmx_text

        # Simulate post-install media detach; network configuration must survive intact
        updated_vmx = update_vmx_boot_and_media(
            vmx_text,
            iso_path="",
            iso_connected=False,
            seed_iso_path="",
            seed_connected=False,
            boot_order="hdd,cdrom",
        )
        assert f'ethernet0.connectionType = "{network_mode.value}"' in updated_vmx

        audit = db.query(AuditLogRecord).filter_by(action="PROVISION").order_by(AuditLogRecord.id.desc()).first()
        assert audit is not None and audit.mode == network_mode.value
        db.close()

    @pytest.mark.parametrize("network_type", ["nat", "bridged"])
    def test_golden_image_vmx_nat_and_bridged_independent_of_image_metadata(self, network_type):
        # MachineImageRecord must remain completely network-independent
        image_cols = set(MachineImageRecord.__table__.columns.keys())
        assert "network_mode" not in image_cols
        assert "network_type" not in image_cols

        vmx_text = generate_vmx_content(
            display_name=f"golden-{network_type}-vm",
            guest_os="ubuntu-64",
            cpus=2,
            memory_mb=2048,
            disk_filename="clone.vmdk",
            network_type=network_type,
            iso_path=None,
            seed_iso_path=r"C:\mini-cloud\vms_storage\golden\seed.iso",
            boot_order="hdd,cdrom",
        )
        assert f'ethernet0.connectionType = "{network_type}"' in vmx_text
        assert 'ethernet0.present = "TRUE"' in vmx_text
        assert vmx_text.count("ethernet0.present") == 1
        assert "ethernet1." not in vmx_text
        assert "ethernet0.vnet" not in vmx_text
        assert 'ide1:0.present = "TRUE"' in vmx_text
        assert "ide1:1" not in vmx_text

    def test_invalid_network_mode_rejected(self):
        assert {"nat", "bridged"}.issubset(SUPPORTED_NETWORK_TYPES)
        with pytest.raises(VMXValidationError, match="Invalid network type"):
            generate_vmx_content("bad-net", "ubuntu-64", network_type="invalid_mode")

        with pytest.raises(PydanticValidationError):
            ProvisionVMRequest(
                name="bad-net-req",
                guest_os="ubuntu-64",
                storage_directory=r"C:\mini-cloud\vms_storage",
                network_mode="invalid_mode",  # type: ignore[arg-type]
            )


class TestNetworkDiscoveryRouting:
    @pytest.mark.asyncio
    async def test_bridged_skips_vmware_nat_dhcp_and_uses_vmrun_or_arp(self, tmp_path):
        TestSession = _setup_test_db(tmp_path)
        db = TestSession()
        vmx = tmp_path / "bridged.vmx"
        vmx.write_text(
            'ethernet0.connectionType = "bridged"\n'
            'ethernet0.generatedAddress = "00:0c:29:aa:bb:cc"\n',
            encoding="utf-8",
        )
        vm = VMRecord(name="bridged-vm", vmx_path=str(vmx), status="running", cpus=2, memory_mb=2048, guest_os="ubuntu-64")
        db.add(vm)
        db.commit()
        db.refresh(vm)

        mock_driver = MagicMock()
        mock_driver.get_guest_ip = AsyncMock(return_value="192.168.1.145")
        orch = InstallationOrchestrator(driver=mock_driver)

        with patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases") as mock_dhcp:
            ip, port = await orch._resolve_guest_host(vm.id, db, timeout=5, poll_interval=0.05)

        assert ip == "192.168.1.145"
        assert port == 22
        assert mock_dhcp.call_count == 0
        db.close()

    @pytest.mark.asyncio
    async def test_bridged_timeout_raises_actionable_error_never_ready(self, tmp_path):
        TestSession = _setup_test_db(tmp_path)
        db = TestSession()
        vmx = tmp_path / "bridged-timeout.vmx"
        vmx.write_text(
            'ethernet0.connectionType = "bridged"\n'
            'ethernet0.generatedAddress = "00:0c:29:aa:bb:dd"\n',
            encoding="utf-8",
        )
        vm = VMRecord(name="bridged-to", vmx_path=str(vmx), status="running", cpus=2, memory_mb=2048, guest_os="ubuntu-64")
        db.add(vm)
        db.commit()
        db.refresh(vm)

        mock_driver = MagicMock()
        mock_driver.get_guest_ip = AsyncMock(return_value=None)
        orch = InstallationOrchestrator(driver=mock_driver)

        with (
            patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases") as mock_dhcp,
            patch("app.services.installation_orchestrator._lookup_ip_from_arp_table", new=AsyncMock(return_value=None)),
        ):
            with pytest.raises(RuntimeError, match="Bridged LAN/Wi-Fi"):
                await orch._resolve_guest_host(vm.id, db, timeout=0.1, poll_interval=0.02)

        assert mock_dhcp.call_count == 0
        db.close()

    @pytest.mark.asyncio
    async def test_nat_uses_vmware_dhcp_lease_with_cidr_validation(self, tmp_path):
        TestSession = _setup_test_db(tmp_path)
        db = TestSession()
        vmx = tmp_path / "nat.vmx"
        vmx.write_text(
            'ethernet0.connectionType = "nat"\n'
            'ethernet0.generatedAddress = "00:0c:29:11:22:33"\n',
            encoding="utf-8",
        )
        vm = VMRecord(name="nat-vm", vmx_path=str(vmx), status="running", cpus=2, memory_mb=2048, guest_os="ubuntu-64")
        db.add(vm)
        db.commit()
        db.refresh(vm)

        mock_driver = MagicMock()
        orch = InstallationOrchestrator(driver=mock_driver)

        with patch("app.services.installation_orchestrator._lookup_ip_from_vmware_dhcp_leases", return_value="192.168.233.150") as mock_dhcp:
            ip, port = await orch._resolve_guest_host(vm.id, db, timeout=5, poll_interval=0.05)

        assert ip == "192.168.233.150"
        assert port == 22
        assert mock_dhcp.call_count == 1
        db.close()
