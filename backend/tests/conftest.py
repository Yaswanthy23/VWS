import sys
from pathlib import Path

# Add backend directory to sys.path so 'app' is importable
backend_root = Path(__file__).resolve().parent.parent
if str(backend_root) not in sys.path:
    sys.path.insert(0, str(backend_root))

from typing import List, Optional
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

from app.core.database import Base, get_db, init_db
from app.core.token_service import create_access_token
from app.drivers.base import BaseHypervisorDriver
from app.models.domain import VMStatus, PowerMode
from app.models.orm import UserRecord
from app.main import app
from app.api.deps import get_hypervisor_driver
from app.services.session_service import create_session


class MockHypervisorDriver(BaseHypervisorDriver):
    """
    Mock driver for safe automated unit & integration testing.
    Maintains in-memory state; executes zero external commands.
    """
    def __init__(self):
        self.running_vms: set[str] = set()
        self.suspended_vms: set[str] = set()
        self.guest_ips: dict[str, str] = {}
        self.created_disks: list[dict] = []

    async def list_running_vms(self) -> List[str]:
        return list(self.running_vms)

    async def get_vm_status(self, vmx_path: str) -> VMStatus:
        canonical = str(Path(vmx_path).resolve())
        if canonical in self.running_vms:
            return VMStatus.RUNNING
        if canonical in self.suspended_vms:
            return VMStatus.SUSPENDED
        return VMStatus.STOPPED

    async def start(self, vmx_path: str, gui: bool = False) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.add(canonical)
        self.suspended_vms.discard(canonical)

    async def stop(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.discard(canonical)
        self.suspended_vms.discard(canonical)

    async def graceful_restart(self, vmx_path: str) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.add(canonical)
        self.suspended_vms.discard(canonical)

    async def hard_reset(self, vmx_path: str) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.add(canonical)
        self.suspended_vms.discard(canonical)

    async def reset(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.add(canonical)
        self.suspended_vms.discard(canonical)

    async def suspend(self, vmx_path: str, mode: PowerMode = PowerMode.SOFT) -> None:
        canonical = str(Path(vmx_path).resolve())
        self.running_vms.discard(canonical)
        self.suspended_vms.add(canonical)

    async def get_guest_ip(self, vmx_path: str, timeout: int = 10) -> Optional[str]:
        canonical = str(Path(vmx_path).resolve())
        return self.guest_ips.get(canonical)

    async def create_disk(
        self,
        disk_path: Path,
        size_gb: int,
        adapter_type: str = "lsilogic",
        disk_type: int = 0,
        timeout: Optional[int] = None,
    ) -> None:
        p = Path(disk_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch()
        self.created_disks.append({
            "path": str(p.resolve()),
            "size_gb": size_gb,
            "adapter_type": adapter_type,
            "disk_type": disk_type,
        })

    async def expand_disk(
        self,
        disk_path: Path,
        new_size_gb: int,
        timeout: Optional[int] = None,
    ) -> None:
        if not hasattr(self, "expanded_disks"):
            self.expanded_disks = []
        self.expanded_disks.append({
            "path": str(Path(disk_path).resolve()),
            "new_size_gb": new_size_gb,
        })

    async def clone_disk_independent(
        self,
        source_vmdk: Path,
        dest_vmdk: Path,
        timeout: Optional[int] = None,
    ) -> dict:
        p = Path(dest_vmdk)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch()
        return {
            "dest_path": str(p.resolve()),
            "disk_format": "monolithicSparse",
            "virtual_size_gb": 20,
            "physical_size_bytes": p.stat().st_size,
            "independent": True,
        }


@pytest.fixture
def mock_driver():
    return MockHypervisorDriver()


@pytest.fixture
def test_db_session(tmp_path):
    """Creates a temporary SQLite database session for testing."""
    db_file = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    init_db(target_engine=engine)

    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture
def sample_storage(tmp_path):
    """
    Creates a temporary approved VM directory with mock .vmx and state files.
    """
    vm_dir = tmp_path / "vm_storage"
    vm_dir.mkdir(parents=True, exist_ok=True)

    # 1. Normal stopped VM
    ubuntu_dir = vm_dir / "Ubuntu22"
    ubuntu_dir.mkdir()
    ubuntu_vmx = ubuntu_dir / "Ubuntu22.vmx"
    ubuntu_vmx.write_text(
        'displayName = "Ubuntu 22.04 LTS"\n'
        'guestOS = "ubuntu-64"\n'
        'memsize = "4096"\n'
        'numvcpus = "4"\n'
        'checkpoint.vmState = ""\n'
    )

    # 2. Suspended VM with genuine checkpoint file
    debian_dir = vm_dir / "Debian12"
    debian_dir.mkdir()
    debian_vmx = debian_dir / "Debian12.vmx"
    debian_vmss = debian_dir / "Debian12.vmss"
    debian_vmss.write_bytes(b"MOCK_SUSPEND_STATE_DATA")
    debian_vmx.write_text(
        'displayName = "Debian 12"\n'
        'guestOS = "debian-64"\n'
        'memsize = "2048"\n'
        'numvcpus = "2"\n'
        'checkpoint.vmState = "Debian12.vmss"\n'
    )

    return vm_dir


@pytest.fixture
def client(test_db_session, mock_driver, monkeypatch, sample_storage):
    """FastAPI TestClient with overridden dependencies and authentic SQLite admin session."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "ALLOWED_VM_DIRECTORIES", [sample_storage.resolve()])
    monkeypatch.setattr(settings, "VM_SEARCH_PATHS", [sample_storage.resolve()])

    def override_get_db():
        yield test_db_session

    def override_get_driver():
        return mock_driver

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_hypervisor_driver] = override_get_driver

    # Create real admin user and session in SQLite
    admin = UserRecord(
        username="fixture_admin",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$qW3j7r6l9qK1eW5zT3b9nA",
        role="admin",
        is_active=True,
    )
    test_db_session.add(admin)
    test_db_session.commit()
    test_db_session.refresh(admin)

    session, jti = create_session(test_db_session, admin.id)
    token = create_access_token(user_id=admin.id, jti=jti, role="admin")

    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def admin_auth(test_db_session):
    admin = UserRecord(
        username="admin_auth_user",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$qW3j7r6l9qK1eW5zT3b9nA",
        role="admin",
        is_active=True,
    )
    test_db_session.add(admin)
    test_db_session.commit()
    test_db_session.refresh(admin)
    session, jti = create_session(test_db_session, admin.id)
    token = create_access_token(user_id=admin.id, jti=jti, role="admin")
    return {"user": admin, "session": session, "token": token, "headers": {"Authorization": f"Bearer {token}"}}


@pytest.fixture
def operator_auth(test_db_session):
    operator = UserRecord(
        username="operator_auth_user",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$qW3j7r6l9qK1eW5zT3b9nA",
        role="operator",
        is_active=True,
    )
    test_db_session.add(operator)
    test_db_session.commit()
    test_db_session.refresh(operator)
    session, jti = create_session(test_db_session, operator.id)
    token = create_access_token(user_id=operator.id, jti=jti, role="operator")
    return {"user": operator, "session": session, "token": token, "headers": {"Authorization": f"Bearer {token}"}}


@pytest.fixture
def viewer_auth(test_db_session):
    viewer = UserRecord(
        username="viewer_auth_user",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$qW3j7r6l9qK1eW5zT3b9nA",
        role="viewer",
        is_active=True,
    )
    test_db_session.add(viewer)
    test_db_session.commit()
    test_db_session.refresh(viewer)
    session, jti = create_session(test_db_session, viewer.id)
    token = create_access_token(user_id=viewer.id, jti=jti, role="viewer")
    return {"user": viewer, "session": session, "token": token, "headers": {"Authorization": f"Bearer {token}"}}


@pytest.fixture
def anonymous_client(client):
    """TestClient without any Authorization header."""
    return TestClient(app)
