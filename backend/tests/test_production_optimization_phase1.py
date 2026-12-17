"""
Production Optimization Phase 1 — Regression Tests (Tasks 1–4).
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import init_db
from app.core.exceptions import ValidationError
from app.models.domain import SSHAuthType, SSHTestConnectionResponse
from app.models.orm import AuditLogRecord, LoginAttemptRecord, SessionRecord, UserRecord
from app.services.autoinstall_boot_iso import AutoinstallBootISOPreparer
from app.services.provisioning_service import VMProvisioningService
from app.services.retention_service import prune_expired_login_attempts, prune_expired_sessions
from app.services.terminal_service import TerminalService


def _make_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'opt.db'}", connect_args={"check_same_thread": False})
    init_db(target_engine=engine)
    return sessionmaker(bind=engine)()


def test_autoinstall_rejects_chained_and_cache_dir_isos_and_excludes_from_listing(tmp_path, monkeypatch):
    iso_root = tmp_path / "isos"
    cache_dir = iso_root / ".autoinstall_cache"
    iso_root.mkdir()
    cache_dir.mkdir()

    base_iso = iso_root / "ubuntu-24.04.4-live-server-amd64.iso"
    base_iso.write_bytes(b"ISO_BASE")
    chained_iso = iso_root / "ubuntu-24.04.4-live-server-amd64-autoinstall-deadbeef1234.iso"
    chained_iso.write_bytes(b"ISO_CHAINED")
    cached_iso = cache_dir / "ubuntu-24.04.4-live-server-amd64-autoinstall-abcdef123456.iso"
    cached_iso.write_bytes(b"ISO_CACHED")

    monkeypatch.setattr(settings, "ALLOWED_ISO_DIRECTORIES", [iso_root])
    monkeypatch.setattr(settings, "AUTOINSTALL_ISO_CACHE_DIR", cache_dir)

    preparer = AutoinstallBootISOPreparer(cache_dir=cache_dir, allowed_iso_dirs=[iso_root])
    assert preparer.validate_source_iso(base_iso) == base_iso.resolve()

    with pytest.raises(ValidationError, match="already an autoinstall cache ISO"):
        preparer.validate_source_iso(chained_iso)

    with pytest.raises(ValidationError, match="already an autoinstall cache ISO|inside the autoinstall cache"):
        preparer.validate_source_iso(cached_iso)

    listed = VMProvisioningService.list_available_isos()
    assert [i.filename for i in listed] == ["ubuntu-24.04.4-live-server-amd64.iso"]


@pytest.mark.asyncio
async def test_audit_optimization_skips_successful_ssh_test_and_ticket_issued(tmp_path):
    db = _make_db(tmp_path)
    cred_svc = MagicMock()
    cred_svc.get_decrypted_credentials.return_value = {
        "vmx_path": str(tmp_path / "vm.vmx"),
        "vm_name": "vm1",
        "username": "ubuntu",
        "port": 22,
        "auth_type": SSHAuthType.PASSWORD,
        "secret": "pw",
        "passphrase": None,
        "host_override": "192.168.233.10",
    }
    ssh_provider = MagicMock()
    ssh_provider.test_connection = AsyncMock(
        side_effect=[
            SSHTestConnectionResponse(success=True, message="OK", host="192.168.233.10", port=22, latency_ms=5.0),
            SSHTestConnectionResponse(success=False, message="Permission denied", host="192.168.233.10", port=22),
        ]
    )
    term_svc = TerminalService(db=db, ssh_provider=ssh_provider, credential_service=cred_svc, driver=MagicMock())

    # 1. Successful SSH test -> NO audit entry
    res_ok = await term_svc.test_ssh_connection(vm_id=1, user_id="admin")
    assert res_ok.success is True
    assert db.query(AuditLogRecord).count() == 0

    # 2. Failed SSH test -> audit entry recorded
    res_fail = await term_svc.test_ssh_connection(vm_id=1, user_id="admin")
    assert res_fail.success is False
    logs = db.query(AuditLogRecord).all()
    assert len(logs) == 1
    assert logs[0].action == "SSH_TEST_CONNECTION" and logs[0].status == "failed"

    # 3. Terminal ticket issuance -> NO redundant SSH_TERMINAL_TICKET_ISSUED entry
    ticket = await term_svc.create_terminal_ticket(vm_id=1, user_id="admin")
    assert ticket.ticket
    assert db.query(AuditLogRecord).filter_by(action="SSH_TERMINAL_TICKET_ISSUED").count() == 0
    db.close()


def test_retention_prunes_old_sessions_and_login_attempts_safely(tmp_path):
    db = _make_db(tmp_path)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    old = now - timedelta(days=10)
    recent = now - timedelta(days=2)

    u = UserRecord(username="admin", password_hash="hash", role="admin", is_active=True)
    db.add(u)
    db.flush()

    db.add_all([
        SessionRecord(user_id=u.id, token_id="old-expired", created_at=old, expires_at=old),
        SessionRecord(user_id=u.id, token_id="old-revoked", created_at=old, expires_at=now + timedelta(hours=1), revoked_at=old),
        SessionRecord(user_id=u.id, token_id="recent-expired", created_at=recent, expires_at=recent),
        SessionRecord(user_id=u.id, token_id="active", created_at=now, expires_at=now + timedelta(hours=12)),
    ])
    db.add_all([
        LoginAttemptRecord(key="ip:1.2.3.4", attempt_count=3, first_attempt_at=old, last_attempt_at=old, blocked_until=None),
        LoginAttemptRecord(key="ip:5.6.7.8", attempt_count=5, first_attempt_at=old, last_attempt_at=old, blocked_until=now + timedelta(minutes=10)),
        LoginAttemptRecord(key="ip:9.9.9.9", attempt_count=1, first_attempt_at=recent, last_attempt_at=recent, blocked_until=None),
    ])
    db.commit()

    assert prune_expired_sessions(db, older_than_days=7, dry_run=True) == 2
    assert prune_expired_sessions(db, older_than_days=7) == 2
    remaining_tokens = {s.token_id for s in db.query(SessionRecord).all()}
    assert remaining_tokens == {"recent-expired", "active"}

    assert prune_expired_login_attempts(db, older_than_days=7, dry_run=True) == 1
    assert prune_expired_login_attempts(db, older_than_days=7) == 1
    remaining_keys = {a.key for a in db.query(LoginAttemptRecord).all()}
    assert remaining_keys == {"ip:5.6.7.8", "ip:9.9.9.9"}
    db.close()


def test_websocket_origin_strict_in_production_mode(monkeypatch):
    term_svc = TerminalService(db=MagicMock(), ssh_provider=MagicMock(), credential_service=MagicMock(), driver=MagicMock())
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", ["https://vws.example.com"])

    ws_allowed = SimpleNamespace(headers={"origin": "https://vws.example.com"})
    ws_lan = SimpleNamespace(headers={"origin": "http://192.168.1.50:3000"})

    monkeypatch.setattr(settings, "DEBUG", False)
    assert term_svc.validate_origin(ws_allowed) is True
    assert term_svc.validate_origin(ws_lan) is False

    monkeypatch.setattr(settings, "DEBUG", True)
    assert term_svc.validate_origin(ws_lan) is True
