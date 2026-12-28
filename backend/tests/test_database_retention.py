"""Comprehensive tests for VWS database retention, OAuth security preservation,
audit archival verification, SQLite maintenance, scheduler lifecycle, and RBAC."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path
import threading
import time
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_session_user, get_db
from app.core.database import Base, init_db
from app.core.logging import setup_logging
from app.core.password import hash_password
from app.main import app
from app.models.domain import MCPTokenExchangeRequest, UserRole
from app.models.orm import (
    AuditLogRecord,
    LoginAttemptRecord,
    MCPAuthCodeRecord,
    OAuthClientRecord,
    OAuthRefreshTokenRecord,
    SessionRecord,
    UserRecord,
)
from app.services.mcp_oauth_service import exchange_authorization_code
from app.services.retention_scheduler import RetentionScheduler
from app.services.retention_service import (
    _delete_ids_in_batches,
    archive_audit_logs,
    get_sqlite_storage_stats,
    prune_expired_login_attempts,
    prune_expired_sessions,
    prune_oauth_auth_codes,
    prune_oauth_refresh_tokens,
    run_manual_sqlite_vacuum,
    run_retention_cycle,
)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _make_file_db(tmp_path: Path, name: str = "retention_test.db"):
    db_file = tmp_path / name
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    init_db(target_engine=engine)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, SessionFactory, db_file


def _seed_user(db, username: str = "ret-user", role: str = UserRole.AI_OPERATOR.value) -> UserRecord:
    u = UserRecord(
        username=username,
        password_hash=hash_password("StrongPass123!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def test_session_and_login_attempt_retention_and_preservation(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old = now - timedelta(days=10)
    recent = now - timedelta(days=2)

    with SessionFactory() as db:
        u = _seed_user(db)
        pinned_sess = SessionRecord(user_id=u.id, token_id="pinned-old-revoked", created_at=old, expires_at=old, revoked_at=old)
        db.add_all([
            SessionRecord(user_id=u.id, token_id="old-expired", created_at=old, expires_at=old),
            SessionRecord(user_id=u.id, token_id="old-revoked", created_at=old, expires_at=now + timedelta(hours=1), revoked_at=old),
            SessionRecord(user_id=u.id, token_id="recent-expired", created_at=recent, expires_at=recent),
            SessionRecord(user_id=u.id, token_id="active", created_at=now, expires_at=now + timedelta(hours=12)),
            pinned_sess,
        ])
        db.commit()
        db.refresh(pinned_sess)

        # Pin one old revoked session with a retained OAuth refresh token
        db.add(
            OAuthRefreshTokenRecord(
                token_hash=hashlib.sha256(b"rt-pin").hexdigest(),
                family_id="fam-pin",
                session_id=pinned_sess.id,
                user_id=u.id,
                client_id="vws-mcp-bridge",
                created_at=old,
                expires_at=now + timedelta(days=15),
            )
        )
        db.add_all([
            LoginAttemptRecord(key="ip:old-stale", attempt_count=3, first_attempt_at=old, last_attempt_at=old, blocked_until=None),
            LoginAttemptRecord(key="ip:active-block", attempt_count=5, first_attempt_at=old, last_attempt_at=old, blocked_until=now + timedelta(minutes=15)),
            LoginAttemptRecord(key="ip:recent", attempt_count=1, first_attempt_at=recent, last_attempt_at=recent, blocked_until=None),
        ])
        db.commit()

        # Dry-run must not delete anything
        assert prune_expired_sessions(db, older_than_days=7, dry_run=True) == 2
        assert db.query(SessionRecord).count() == 5

        # Execute cleanup: old-expired + old-revoked deleted; active, recent-expired, and pinned preserved
        assert prune_expired_sessions(db, older_than_days=7) == 2
        remaining_tokens = {s.token_id for s in db.query(SessionRecord).all()}
        assert remaining_tokens == {"recent-expired", "active", "pinned-old-revoked"}

        # Idempotent repeat
        assert prune_expired_sessions(db, older_than_days=7) == 0

        # Login attempts: active block preserved even though last_attempt_at is old
        assert prune_expired_login_attempts(db, older_than_days=7, dry_run=True) == 1
        assert prune_expired_login_attempts(db, older_than_days=7) == 1
        remaining_keys = {a.key for a in db.query(LoginAttemptRecord).all()}
        assert remaining_keys == {"ip:active-block", "ip:recent"}
        assert prune_expired_login_attempts(db, older_than_days=7) == 0


def test_oauth_auth_codes_and_refresh_token_security_after_cleanup(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old_25h = now - timedelta(hours=25)
    old_35d = now - timedelta(days=35)

    with SessionFactory() as db:
        u = _seed_user(db, username="oauth-ret-user")
        db.add(
            OAuthClientRecord(
                client_id="vws-dcr-testclient",
                client_name="Test Client",
                redirect_uris_json=json.dumps(["https://antigravity.google/oauth-callback"]),
                grant_types_json=json.dumps(["authorization_code", "refresh_token"]),
                response_types_json=json.dumps(["code"]),
                token_endpoint_auth_method="none",
                scope="vws:mcp",
                is_active=True,
            )
        )
        sess = SessionRecord(user_id=u.id, token_id="oauth-sess", created_at=old_35d, expires_at=now + timedelta(days=1))
        db.add(sess)
        db.commit()
        db.refresh(sess)

        # Auth codes: 1 expired >24h, 1 consumed >24h, 1 active unused
        db.add_all([
            MCPAuthCodeRecord(
                code_hash=hashlib.sha256(b"code-exp").hexdigest(),
                user_id=u.id,
                client_id="vws-dcr-testclient",
                redirect_uri="https://antigravity.google/oauth-callback",
                code_challenge="A" * 43,
                state="state-12345678",
                created_at=old_25h,
                expires_at=old_25h,
            ),
            MCPAuthCodeRecord(
                code_hash=hashlib.sha256(b"code-used").hexdigest(),
                user_id=u.id,
                client_id="vws-dcr-testclient",
                redirect_uri="https://antigravity.google/oauth-callback",
                code_challenge="B" * 43,
                state="state-12345678",
                created_at=old_25h,
                expires_at=now + timedelta(minutes=1),
                used_at=old_25h,
            ),
            MCPAuthCodeRecord(
                code_hash=hashlib.sha256(b"code-active").hexdigest(),
                user_id=u.id,
                client_id="vws-dcr-testclient",
                redirect_uri="https://antigravity.google/oauth-callback",
                code_challenge="C" * 43,
                state="state-12345678",
                created_at=now,
                expires_at=now + timedelta(seconds=60),
            ),
        ])

        # Active family: an old rotated token (>35d) + a current active token
        old_rotated_raw = "old-rotated-token-in-active-family-1234567890"
        active_raw = "current-active-token-in-active-family-1234567890"
        db.add_all([
            OAuthRefreshTokenRecord(
                token_hash=hashlib.sha256(old_rotated_raw.encode()).hexdigest(),
                family_id="fam-active",
                session_id=sess.id,
                user_id=u.id,
                client_id="vws-dcr-testclient",
                created_at=old_35d,
                expires_at=old_35d,
                rotated_at=old_35d,
            ),
            OAuthRefreshTokenRecord(
                token_hash=hashlib.sha256(active_raw.encode()).hexdigest(),
                family_id="fam-active",
                session_id=sess.id,
                user_id=u.id,
                client_id="vws-dcr-testclient",
                created_at=now,
                expires_at=now + timedelta(days=20),
            ),
            # Inactive family: expired >35d & revoked >35d -> eligible for deletion
            OAuthRefreshTokenRecord(
                token_hash=hashlib.sha256(b"dead-rt-12345678901234567890").hexdigest(),
                family_id="fam-dead",
                session_id=sess.id,
                user_id=u.id,
                client_id="vws-dcr-testclient",
                created_at=old_35d,
                expires_at=old_35d,
                revoked_at=old_35d,
            ),
        ])
        db.commit()

        assert prune_oauth_auth_codes(db, older_than_hours=24) == 2
        assert db.query(MCPAuthCodeRecord).count() == 1

        # Only dead family token is pruned; active family's old rotated token is preserved for reuse detection
        assert prune_oauth_refresh_tokens(db, older_than_days=30) == 1
        assert db.query(OAuthRefreshTokenRecord).filter(OAuthRefreshTokenRecord.family_id == "fam-active").count() == 2

        # Replay of old rotated token STILL triggers reuse detection & revokes entire family + session
        with pytest.raises(Exception):
            exchange_authorization_code(
                db,
                MCPTokenExchangeRequest(
                    grant_type="refresh_token",
                    client_id="vws-dcr-testclient",
                    refresh_token=old_rotated_raw,
                ),
            )
        db.refresh(sess)
        assert sess.revoked_at is not None
        active_rec = db.query(OAuthRefreshTokenRecord).filter(
            OAuthRefreshTokenRecord.token_hash == hashlib.sha256(active_raw.encode()).hexdigest()
        ).first()
        assert active_rec.revoked_at is not None


def test_audit_log_retention_archival_verification_and_explicit_approval(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old_100d = now - timedelta(days=100)
    archive_dir = tmp_path / "archives"

    with SessionFactory() as db:
        db.add_all([
            AuditLogRecord(timestamp=old_100d, action="VM_LIST", status="success", details="old-1"),
            AuditLogRecord(timestamp=old_100d, action="VM_START", status="success", details="old-2"),
            AuditLogRecord(timestamp=now - timedelta(days=10), action="VM_STOP", status="success", details="recent"),
        ])
        db.commit()

        # Scheduled retention cycle NEVER deletes audit logs
        report = run_retention_cycle(db, dry_run=False)
        audit_cat = next(c for c in report["categories"] if c["category"] == "audit_logs")
        assert audit_cat["eligible_count"] == 2
        assert audit_cat["deleted_count"] == 0
        assert db.query(AuditLogRecord).count() == 3

        # Archive without approve_delete preserves DB records and verifies SHA-256
        arch_only = archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=False)
        assert arch_only["verified"] is True
        assert arch_only["archived_count"] == 2
        assert arch_only["deleted_count"] == 0
        assert Path(arch_only["archive_path"]).exists()
        assert Path(arch_only["manifest_path"]).exists()
        assert db.query(AuditLogRecord).count() == 3

        # Archive with approve_delete=True deletes only verified archived rows
        arch_del = archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=True)
        assert arch_del["verified"] is True
        assert arch_del["deleted_count"] == 2
        assert db.query(AuditLogRecord).count() == 1


def test_transaction_rollback_and_sqlite_lock_retry(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old = now - timedelta(days=10)

    with SessionFactory() as db:
        u = _seed_user(db, username="lock-user")
        db.add(SessionRecord(user_id=u.id, token_id="lock-sess", created_at=old, expires_at=old))
        db.commit()

        # 1. Rollback on unexpected failure
        orig_commit = db.commit
        def _boom():
            raise RuntimeError("disk error")
        db.commit = _boom
        with pytest.raises(RuntimeError):
            _delete_ids_in_batches(db, SessionRecord, db.query(SessionRecord.id))
        db.commit = orig_commit
        assert db.query(SessionRecord).count() == 1

        # 2. Retry transient SQLite "database is locked" error and succeed
        calls = {"n": 0}
        def _flaky_commit():
            calls["n"] += 1
            if calls["n"] == 1:
                raise OperationalError("DELETE", {}, Exception("database is locked"))
            return orig_commit()
        db.commit = _flaky_commit
        deleted = _delete_ids_in_batches(db, SessionRecord, db.query(SessionRecord.id))
        db.commit = orig_commit
        assert deleted == 1
        assert calls["n"] == 2


def test_scheduler_concurrency_protection_and_clean_shutdown(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    scheduler = RetentionScheduler(session_factory=SessionFactory, interval_seconds=3600, initial_delay_seconds=60)

    # Acquire lock to simulate in-flight retention job; concurrent run must be skipped
    assert scheduler._exec_lock.acquire(blocking=False) is True
    try:
        assert scheduler.run_once_sync(dry_run=True) is None
    finally:
        scheduler._exec_lock.release()

    # Start and immediately stop scheduler -> clean shutdown, no immediate startup deletion
    async def _run():
        await scheduler.start()
        assert scheduler.is_started is True
        await scheduler.stop()
        assert scheduler.is_started is False

    asyncio.run(_run())


def test_manual_vacuum_requires_approval_and_retention_api_rbac(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    with SessionFactory() as db:
        with pytest.raises(ValueError):
            run_manual_sqlite_vacuum(db, approve_vacuum=False)
        stats = get_sqlite_storage_stats(db)
        assert stats["sqlite"] is True
        vac = run_manual_sqlite_vacuum(db, approve_vacuum=True)
        assert vac["executed"] is True

    # RBAC check on /api/v1/system/retention/*
    def _override_db():
        with SessionFactory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(app)
        # Viewer / AI operator denied
        app.dependency_overrides[get_current_session_user] = lambda: MagicMock(
            user=MagicMock(id=2, username="ai-op", role="ai_operator", is_active=True),
            username="ai-op",
            permissions={"vm:read", "system:read"},
            has_permission=lambda p: p in {"vm:read", "system:read"},
        )
        assert client.get("/api/v1/system/retention/status").status_code == 403
        assert client.post("/api/v1/system/retention/run", json={"dry_run": True}).status_code == 403

        # Admin allowed, confirm=true enforced for destructive run
        app.dependency_overrides[get_current_session_user] = lambda: MagicMock(
            user=MagicMock(id=1, username="admin", role="admin", is_active=True),
            username="admin",
            permissions={"*"},
            has_permission=lambda p: True,
        )
        assert client.get("/api/v1/system/retention/status").status_code == 200
        assert client.post("/api/v1/system/retention/run", json={"dry_run": False, "confirm": False}).status_code == 400
        r_dry = client.post("/api/v1/system/retention/run", json={"dry_run": True})
        assert r_dry.status_code == 200
        assert r_dry.json()["dry_run"] is True
    finally:
        app.dependency_overrides.clear()


def test_optional_rotating_file_logging(tmp_path: Path):
    log_path = tmp_path / "logs" / "vws.log"
    lgr = setup_logging(debug=False, log_file=log_path, max_bytes=1024, backup_count=2)
    lgr.info("Retention test log entry")
    for h in logging.getLogger().handlers:
        h.flush()
    assert log_path.exists()
    # Reset back to stdout-only default
    setup_logging(debug=False)


def test_archival_interruption_db_failure_repeated_and_malformed(tmp_path: Path, monkeypatch):
    from app.services.retention_service import verify_audit_archive

    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old_100d = now - timedelta(days=100)
    archive_dir = tmp_path / "archives"

    with SessionFactory() as db:
        db.add_all([
            AuditLogRecord(timestamp=old_100d, action="VM_LIST", status="success", details="a1"),
            AuditLogRecord(timestamp=old_100d, action="VM_START", status="success", details="a2"),
        ])
        db.commit()

        # 1. Process interruption during archival (os.replace fails -> .tmp cleaned up, 0 DB rows deleted)
        def _fail_replace(*args, **kwargs):
            raise OSError("Simulated crash during rename")
        monkeypatch.setattr("app.services.retention_service.os.replace", _fail_replace)
        with pytest.raises(OSError):
            archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=True)
        monkeypatch.undo()
        assert list(archive_dir.glob("*.jsonl")) == []
        assert list(archive_dir.glob("*.tmp")) == []
        assert db.query(AuditLogRecord).count() == 2

        # 2. Repeated archival of same range creates distinct non-overwriting archives + .meta.json
        a1 = archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=False)
        a2 = archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=False)
        assert a1["archive_path"] != a2["archive_path"]
        assert Path(a1["archive_path"]).exists()
        assert Path(a2["archive_path"]).exists()
        meta = json.loads(Path(a1["metadata_path"]).read_text(encoding="utf-8"))
        assert meta["record_count"] == 2
        assert meta["sha256"] == a1["sha256"]

        # 3. Malformed / incomplete archive fails verification and deletes 0 rows
        tampered = Path(a1["archive_path"])
        tampered.write_text('{"id": 1}\n{"id": ', encoding="utf-8")
        assert verify_audit_archive(tampered, a1["sha256"], [1, 2]) is False
        monkeypatch.setattr("app.services.retention_service.verify_audit_archive", lambda *a, **kw: False)
        with pytest.raises(RuntimeError):
            archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=True)
        monkeypatch.undo()
        assert db.query(AuditLogRecord).count() == 2

        # 4. Archive exists & verified, but DB deletion fails -> archive intact, DB rows preserved
        orig_commit = db.commit
        def _fail_db_delete():
            raise RuntimeError("DB delete failed")
        monkeypatch.setattr(db, "commit", _fail_db_delete)
        with pytest.raises(RuntimeError):
            archive_audit_logs(db, older_than_days=90, archive_dir=archive_dir, dry_run=False, approve_delete=True)
        monkeypatch.undo()
        db.commit = orig_commit
        assert db.query(AuditLogRecord).count() == 2


def test_sqlite_lock_timeout_exhaustion(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old = now - timedelta(days=10)
    with SessionFactory() as db:
        u = _seed_user(db, username="timeout-user")
        db.add(SessionRecord(user_id=u.id, token_id="timeout-sess", created_at=old, expires_at=old))
        db.commit()

        orig_commit = db.commit
        def _always_locked():
            raise OperationalError("DELETE", {}, Exception("database is locked"))
        db.commit = _always_locked
        with pytest.raises(OperationalError):
            _delete_ids_in_batches(db, SessionRecord, db.query(SessionRecord.id))
        db.commit = orig_commit
        assert db.query(SessionRecord).count() == 1


def test_concurrent_retention_and_oauth_refresh_and_pruned_code_replay(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    old_35d = now - timedelta(days=35)
    old_25h = now - timedelta(hours=25)

    with SessionFactory() as db:
        u = _seed_user(db, username="conc-user")
        db.add(
            OAuthClientRecord(
                client_id="vws-dcr-conc",
                client_name="Conc Client",
                redirect_uris_json=json.dumps(["https://antigravity.google/oauth-callback"]),
                grant_types_json=json.dumps(["authorization_code", "refresh_token"]),
                response_types_json=json.dumps(["code"]),
                token_endpoint_auth_method="none",
                scope="vws:mcp",
                is_active=True,
            )
        )
        sess = SessionRecord(user_id=u.id, token_id="conc-sess", created_at=old_35d, expires_at=now + timedelta(days=1))
        db.add(sess)
        db.commit()
        db.refresh(sess)

        rt_raw = "conc-active-refresh-token-12345678901234567890"
        db.add(
            OAuthRefreshTokenRecord(
                token_hash=hashlib.sha256(rt_raw.encode()).hexdigest(),
                family_id="fam-conc",
                session_id=sess.id,
                user_id=u.id,
                client_id="vws-dcr-conc",
                created_at=old_35d,
                expires_at=now + timedelta(days=10),
            )
        )
        used_code = "used-auth-code-to-prune-1234567890123456"
        db.add(
            MCPAuthCodeRecord(
                code_hash=hashlib.sha256(used_code.encode()).hexdigest(),
                user_id=u.id,
                client_id="vws-dcr-conc",
                redirect_uri="https://antigravity.google/oauth-callback",
                code_challenge="A" * 43,
                state="state-12345678",
                created_at=old_25h,
                expires_at=old_25h,
                used_at=old_25h,
            )
        )
        db.commit()

        # Prune auth codes, then verify pruned code cannot be reused
        assert prune_oauth_auth_codes(db, older_than_hours=24) == 1
        with pytest.raises(Exception):
            exchange_authorization_code(
                db,
                MCPTokenExchangeRequest(
                    grant_type="authorization_code",
                    client_id="vws-dcr-conc",
                    code=used_code,
                    code_verifier="V" * 43,
                    redirect_uri="https://antigravity.google/oauth-callback",
                ),
            )

        # Concurrent retention + OAuth refresh rotation
        errors = []
        def _do_refresh():
            with SessionFactory() as db2:
                try:
                    res = exchange_authorization_code(
                        db2,
                        MCPTokenExchangeRequest(
                            grant_type="refresh_token",
                            client_id="vws-dcr-conc",
                            refresh_token=rt_raw,
                        ),
                    )
                    assert res["refresh_token"] != rt_raw
                except Exception as exc:
                    errors.append(exc)

        def _do_retention():
            with SessionFactory() as db3:
                try:
                    run_retention_cycle(db3, dry_run=False)
                except Exception as exc:
                    errors.append(exc)

        t1 = threading.Thread(target=_do_refresh)
        t2 = threading.Thread(target=_do_retention)
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        assert errors == []


def test_scheduler_shutdown_waits_for_running_task(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    scheduler = RetentionScheduler(session_factory=SessionFactory, interval_seconds=3600, initial_delay_seconds=0)
    started = threading.Event()
    finished = threading.Event()

    def _slow_run(*, dry_run: bool = False):
        started.set()
        time.sleep(0.15)
        finished.set()
        return {"total_eligible": 0, "total_deleted": 0, "errors": []}

    scheduler.run_once_sync = _slow_run  # type: ignore[method-assign]

    async def _run():
        await scheduler.start()
        while not started.is_set():
            await asyncio.sleep(0.01)
        await scheduler.stop(timeout_seconds=2.0)
        assert finished.is_set() is True

    asyncio.run(_run())


def test_audit_archive_api_sanitizes_server_paths(tmp_path: Path):
    _, SessionFactory, _ = _make_file_db(tmp_path)
    now = _now()
    with SessionFactory() as db:
        db.add(AuditLogRecord(timestamp=now - timedelta(days=100), action="VM_LIST", status="success"))
        db.commit()

    def _override_db():
        with SessionFactory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_session_user] = lambda: MagicMock(
        user=MagicMock(id=1, username="admin", role="admin", is_active=True),
        username="admin",
        permissions={"*"},
        has_permission=lambda p: True,
    )
    try:
        client = TestClient(app)
        resp = client.post("/api/v1/system/retention/audit-archive", json={"older_than_days": 90, "dry_run": True})
        assert resp.status_code == 200
        body = resp.json()
        assert "archive_path" not in body
        assert "manifest_path" not in body
        assert "archive_filename" in body
    finally:
        app.dependency_overrides.clear()
