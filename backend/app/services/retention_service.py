"""
Database Retention, Audit Archival, and SQLite Maintenance Service.

Provides:
- Safe, batched, idempotent retention for:
  1. Expired and revoked user sessions (default 7 days), preserving active sessions
     and any session still referenced by retained OAuth refresh tokens.
  2. Stale login attempts (default 7 days), preserving active login blocks.
  3. Expired and consumed OAuth authorization codes (default 24 hours).
  4. Expired and revoked OAuth refresh tokens (default 30 days), preserving active
     token families so reuse detection and family revocation remain intact.
- Audit log retention reporting and SHA-256-verified archival export (never
  automatically deleting audit logs; explicit admin approval required).
- SQLite storage diagnostics, PRAGMA optimize, and manual-only VACUUM/checkpoint.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, func, or_, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import logger
from app.models.orm import (
    AuditLogRecord,
    LoginAttemptRecord,
    MCPAuthCodeRecord,
    OAuthRefreshTokenRecord,
    SessionRecord,
)

_APPROX_ROW_BYTES: Dict[str, int] = {
    "user_sessions": 256,
    "login_attempts": 256,
    "mcp_auth_codes": 512,
    "oauth_refresh_tokens": 384,
    "audit_logs": 640,
}

_SQLITE_LOCK_RETRIES = 4
_SQLITE_LOCK_BASE_DELAY_S = 0.05
retention_exec_lock = threading.Lock()


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _utc_cutoff(older_than_days: int) -> datetime:
    if older_than_days < 0:
        raise ValueError("older_than_days must be non-negative.")
    return _utc_now_naive() - timedelta(days=older_than_days)


def _utc_cutoff_hours(older_than_hours: int) -> datetime:
    if older_than_hours < 0:
        raise ValueError("older_than_hours must be non-negative.")
    return _utc_now_naive() - timedelta(hours=older_than_hours)


def _iso_or_none(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _is_sqlite_lock_error(exc: OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _delete_ids_in_batches(
    db: Session,
    model: Any,
    id_query: Any,
    *,
    batch_size: int = 500,
) -> int:
    """
    Delete matching rows in small PK batches with SQLite lock/busy retries
    and rollback on failure.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1.")

    total_deleted = 0
    while True:
        batch_ids = [row[0] for row in id_query.order_by(model.id.asc()).limit(batch_size).all()]
        if not batch_ids:
            break

        attempt = 0
        while True:
            try:
                deleted = (
                    db.query(model)
                    .filter(model.id.in_(batch_ids))
                    .delete(synchronize_session=False)
                )
                db.commit()
                total_deleted += int(deleted)
                break
            except OperationalError as exc:
                db.rollback()
                if _is_sqlite_lock_error(exc) and attempt < _SQLITE_LOCK_RETRIES:
                    attempt += 1
                    time.sleep(_SQLITE_LOCK_BASE_DELAY_S * (2 ** (attempt - 1)))
                    continue
                raise
            except Exception:
                db.rollback()
                raise

    return total_deleted


def _session_retention_query(db: Session, older_than_days: int):
    cutoff = _utc_cutoff(older_than_days)
    now = _utc_now_naive()
    pinned_session_ids = db.query(OAuthRefreshTokenRecord.session_id).distinct()
    return db.query(SessionRecord).filter(
        ~SessionRecord.id.in_(pinned_session_ids),
        or_(
            and_(SessionRecord.revoked_at.isnot(None), SessionRecord.revoked_at < cutoff),
            and_(SessionRecord.expires_at < cutoff, SessionRecord.expires_at < now),
        ),
    )


def _login_attempt_retention_query(db: Session, older_than_days: int):
    cutoff = _utc_cutoff(older_than_days)
    now = _utc_now_naive()
    return db.query(LoginAttemptRecord).filter(
        LoginAttemptRecord.last_attempt_at < cutoff,
        or_(
            LoginAttemptRecord.blocked_until.is_(None),
            and_(
                LoginAttemptRecord.blocked_until < now,
                LoginAttemptRecord.blocked_until < cutoff,
            ),
        ),
    )


def _oauth_code_retention_query(db: Session, older_than_hours: int):
    cutoff = _utc_cutoff_hours(older_than_hours)
    now = _utc_now_naive()
    return db.query(MCPAuthCodeRecord).filter(
        or_(
            and_(MCPAuthCodeRecord.used_at.isnot(None), MCPAuthCodeRecord.used_at < cutoff),
            and_(MCPAuthCodeRecord.expires_at < cutoff, MCPAuthCodeRecord.expires_at < now),
        )
    )


def _oauth_refresh_token_retention_query(db: Session, older_than_days: int):
    cutoff = _utc_cutoff(older_than_days)
    now = _utc_now_naive()
    # Preserve every token belonging to a family that still has an active unrotated, unrevoked token,
    # so replay/reuse detection of older rotated tokens in that family remains effective.
    active_families = (
        db.query(OAuthRefreshTokenRecord.family_id)
        .filter(
            OAuthRefreshTokenRecord.revoked_at.is_(None),
            OAuthRefreshTokenRecord.rotated_at.is_(None),
            OAuthRefreshTokenRecord.expires_at >= now,
        )
        .distinct()
    )
    return db.query(OAuthRefreshTokenRecord).filter(
        ~OAuthRefreshTokenRecord.family_id.in_(active_families),
        or_(
            and_(OAuthRefreshTokenRecord.revoked_at.isnot(None), OAuthRefreshTokenRecord.revoked_at < cutoff),
            and_(OAuthRefreshTokenRecord.expires_at < cutoff, OAuthRefreshTokenRecord.expires_at < now),
        ),
    )


def prune_expired_sessions(
    db: Session,
    older_than_days: int = 7,
    *,
    dry_run: bool = False,
    batch_size: int = 500,
) -> int:
    """
    Remove expired or revoked `user_sessions` older than `older_than_days`.
    Never deletes active, unexpired sessions or sessions pinned by retained OAuth refresh tokens.
    """
    query = _session_retention_query(db, older_than_days)
    if dry_run:
        return int(query.count())
    id_query = query.with_entities(SessionRecord.id)
    return _delete_ids_in_batches(db, SessionRecord, id_query, batch_size=batch_size)


def prune_expired_login_attempts(
    db: Session,
    older_than_days: int = 7,
    *,
    dry_run: bool = False,
    batch_size: int = 500,
) -> int:
    """
    Remove stale `login_attempts` older than `older_than_days` that are no longer blocked.
    """
    query = _login_attempt_retention_query(db, older_than_days)
    if dry_run:
        return int(query.count())
    id_query = query.with_entities(LoginAttemptRecord.id)
    return _delete_ids_in_batches(db, LoginAttemptRecord, id_query, batch_size=batch_size)


def prune_oauth_auth_codes(
    db: Session,
    older_than_hours: int = 24,
    *,
    dry_run: bool = False,
    batch_size: int = 500,
) -> int:
    """Remove expired or consumed `mcp_auth_codes` older than `older_than_hours`."""
    query = _oauth_code_retention_query(db, older_than_hours)
    if dry_run:
        return int(query.count())
    id_query = query.with_entities(MCPAuthCodeRecord.id)
    return _delete_ids_in_batches(db, MCPAuthCodeRecord, id_query, batch_size=batch_size)


def prune_oauth_refresh_tokens(
    db: Session,
    older_than_days: int = 30,
    *,
    dry_run: bool = False,
    batch_size: int = 500,
) -> int:
    """
    Remove expired or revoked `oauth_refresh_tokens` older than `older_than_days`,
    preserving active token families for reuse detection.
    """
    query = _oauth_refresh_token_retention_query(db, older_than_days)
    if dry_run:
        return int(query.count())
    id_query = query.with_entities(OAuthRefreshTokenRecord.id)
    return _delete_ids_in_batches(db, OAuthRefreshTokenRecord, id_query, batch_size=batch_size)


def run_sqlite_optimize(db: Session) -> bool:
    """Run PRAGMA optimize on SQLite connections."""
    bind = db.get_bind()
    if bind is None or not str(bind.url).startswith("sqlite"):
        return False
    db.execute(text("PRAGMA optimize;"))
    db.commit()
    return True


def get_sqlite_storage_stats(db: Session) -> Dict[str, Any]:
    """Inspect SQLite page allocation, freelist (reclaimable space), and journal mode."""
    bind = db.get_bind()
    if bind is None or not str(bind.url).startswith("sqlite"):
        return {"sqlite": False}
    page_count = int(db.execute(text("PRAGMA page_count;")).scalar() or 0)
    page_size = int(db.execute(text("PRAGMA page_size;")).scalar() or 0)
    freelist_count = int(db.execute(text("PRAGMA freelist_count;")).scalar() or 0)
    journal_mode = str(db.execute(text("PRAGMA journal_mode;")).scalar() or "")
    return {
        "sqlite": True,
        "journal_mode": journal_mode,
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "db_size_bytes": page_count * page_size,
        "reclaimable_bytes": freelist_count * page_size,
    }


def run_manual_sqlite_vacuum(db: Session, *, approve_vacuum: bool = False) -> Dict[str, Any]:
    """
    Perform manual-only WAL checkpoint + VACUUM to reclaim freelist disk space.
    Must never run automatically during scheduled retention.
    """
    if not approve_vacuum:
        raise ValueError("Explicit approval (approve_vacuum=True) is required to run VACUUM.")
    bind = db.get_bind()
    if bind is None or not str(bind.url).startswith("sqlite"):
        return {"executed": False, "reason": "Not a SQLite database."}

    before = get_sqlite_storage_stats(db)
    db.commit()
    raw_conn = db.connection().connection
    prev_iso = raw_conn.isolation_level
    try:
        raw_conn.isolation_level = None
        cur = raw_conn.cursor()
        if str(before.get("journal_mode", "")).lower() == "wal":
            cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        cur.execute("VACUUM;")
        cur.close()
    finally:
        raw_conn.isolation_level = prev_iso

    after = get_sqlite_storage_stats(db)
    return {
        "executed": True,
        "before": before,
        "after": after,
        "bytes_reclaimed": max(0, before["db_size_bytes"] - after["db_size_bytes"]),
    }


def _build_category_report(
    category: str,
    policy: str,
    eligible_count: int,
    deleted_count: int,
    preserved_count: int,
    oldest_eligible_at: Optional[datetime],
    notes: str,
    errors: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "category": category,
        "policy": policy,
        "eligible_count": eligible_count,
        "deleted_count": deleted_count,
        "preserved_count": preserved_count,
        "oldest_eligible_at": _iso_or_none(oldest_eligible_at),
        "estimated_bytes_impact": eligible_count * _APPROX_ROW_BYTES.get(category, 256),
        "notes": notes,
        "errors": errors or [],
    }


def run_retention_cycle(
    db: Session,
    *,
    dry_run: bool = True,
    session_days: Optional[int] = None,
    login_attempt_days: Optional[int] = None,
    oauth_code_hours: Optional[int] = None,
    oauth_refresh_token_days: Optional[int] = None,
    audit_online_days: Optional[int] = None,
    batch_size: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Execute or dry-run retention across all supported database categories.
    Audit logs are reported for archival eligibility and NEVER automatically deleted.
    """
    s_days = settings.RETENTION_SESSION_DAYS if session_days is None else session_days
    l_days = settings.RETENTION_LOGIN_ATTEMPT_DAYS if login_attempt_days is None else login_attempt_days
    c_hours = settings.RETENTION_OAUTH_CODE_HOURS if oauth_code_hours is None else oauth_code_hours
    r_days = settings.RETENTION_OAUTH_REFRESH_TOKEN_DAYS if oauth_refresh_token_days is None else oauth_refresh_token_days
    a_days = settings.RETENTION_AUDIT_ONLINE_DAYS if audit_online_days is None else audit_online_days
    b_size = settings.RETENTION_BATCH_SIZE if batch_size is None else batch_size

    started_at = datetime.now(timezone.utc)
    categories: List[Dict[str, Any]] = []
    errors: List[str] = []

    # 1. User sessions
    try:
        sess_q = _session_retention_query(db, s_days)
        sess_eligible = int(sess_q.count())
        sess_total = int(db.query(SessionRecord).count())
        sess_oldest = sess_q.with_entities(func.min(SessionRecord.created_at)).scalar()
        sess_deleted = 0 if dry_run else prune_expired_sessions(db, s_days, dry_run=False, batch_size=b_size)
        categories.append(
            _build_category_report(
                "user_sessions",
                f"Delete >{s_days}d past expiry or revocation (preserve active & refresh-pinned)",
                sess_eligible,
                sess_deleted,
                max(0, sess_total - sess_eligible),
                sess_oldest,
                "Preserves active sessions and sessions referenced by retained OAuth refresh tokens.",
            )
        )
    except Exception as exc:
        db.rollback()
        msg = f"user_sessions retention failed: {type(exc).__name__}: {exc}"
        errors.append(msg)
        logger.error("[retention] %s", msg)

    # 2. Login attempts
    try:
        la_q = _login_attempt_retention_query(db, l_days)
        la_eligible = int(la_q.count())
        la_total = int(db.query(LoginAttemptRecord).count())
        la_oldest = la_q.with_entities(func.min(LoginAttemptRecord.last_attempt_at)).scalar()
        la_deleted = 0 if dry_run else prune_expired_login_attempts(db, l_days, dry_run=False, batch_size=b_size)
        categories.append(
            _build_category_report(
                "login_attempts",
                f"Delete >{l_days}d stale attempts (preserve active blocks)",
                la_eligible,
                la_deleted,
                max(0, la_total - la_eligible),
                la_oldest,
                "Preserves active lockout blocks and recent attempts.",
            )
        )
    except Exception as exc:
        db.rollback()
        msg = f"login_attempts retention failed: {type(exc).__name__}: {exc}"
        errors.append(msg)
        logger.error("[retention] %s", msg)

    # 3. OAuth authorization codes
    try:
        code_q = _oauth_code_retention_query(db, c_hours)
        code_eligible = int(code_q.count())
        code_total = int(db.query(MCPAuthCodeRecord).count())
        code_oldest = code_q.with_entities(func.min(MCPAuthCodeRecord.created_at)).scalar()
        code_deleted = 0 if dry_run else prune_oauth_auth_codes(db, c_hours, dry_run=False, batch_size=b_size)
        categories.append(
            _build_category_report(
                "mcp_auth_codes",
                f"Delete >{c_hours}h past expiry or consumption",
                code_eligible,
                code_deleted,
                max(0, code_total - code_eligible),
                code_oldest,
                "Preserves active unused PKCE codes and recent 24h consumption evidence.",
            )
        )
    except Exception as exc:
        db.rollback()
        msg = f"mcp_auth_codes retention failed: {type(exc).__name__}: {exc}"
        errors.append(msg)
        logger.error("[retention] %s", msg)

    # 4. OAuth refresh tokens
    try:
        rt_q = _oauth_refresh_token_retention_query(db, r_days)
        rt_eligible = int(rt_q.count())
        rt_total = int(db.query(OAuthRefreshTokenRecord).count())
        rt_oldest = rt_q.with_entities(func.min(OAuthRefreshTokenRecord.created_at)).scalar()
        rt_deleted = 0 if dry_run else prune_oauth_refresh_tokens(db, r_days, dry_run=False, batch_size=b_size)
        categories.append(
            _build_category_report(
                "oauth_refresh_tokens",
                f"Delete >{r_days}d past expiry or revocation (preserve active families)",
                rt_eligible,
                rt_deleted,
                max(0, rt_total - rt_eligible),
                rt_oldest,
                "Preserves all tokens in active families for reuse detection.",
            )
        )
    except Exception as exc:
        db.rollback()
        msg = f"oauth_refresh_tokens retention failed: {type(exc).__name__}: {exc}"
        errors.append(msg)
        logger.error("[retention] %s", msg)

    # 5. Audit logs (report only — never auto-deleted)
    try:
        audit_cutoff = _utc_cutoff(a_days)
        audit_q = db.query(AuditLogRecord).filter(AuditLogRecord.timestamp < audit_cutoff)
        audit_eligible = int(audit_q.count())
        audit_total = int(db.query(AuditLogRecord).count())
        audit_oldest = audit_q.with_entities(func.min(AuditLogRecord.timestamp)).scalar()
        categories.append(
            _build_category_report(
                "audit_logs",
                f"Retain online >= {a_days}d; archive + verify + explicit approval required before deletion",
                audit_eligible,
                0,
                audit_total,
                audit_oldest,
                "Audit logs are never automatically deleted by scheduled retention.",
            )
        )
    except Exception as exc:
        msg = f"audit_logs reporting failed: {type(exc).__name__}: {exc}"
        errors.append(msg)
        logger.error("[retention] %s", msg)

    optimized = False
    if not dry_run and not errors:
        try:
            optimized = run_sqlite_optimize(db)
        except Exception as exc:
            logger.warning("[retention] PRAGMA optimize skipped: %s", type(exc).__name__)

    return {
        "dry_run": dry_run,
        "started_at": started_at.isoformat(),
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "total_eligible": sum(c["eligible_count"] for c in categories if c["category"] != "audit_logs"),
        "total_deleted": sum(c["deleted_count"] for c in categories),
        "sqlite_optimized": optimized,
        "storage_stats": get_sqlite_storage_stats(db),
        "categories": categories,
        "errors": errors,
    }


def verify_audit_archive(
    archive_file: Path,
    expected_sha256: str,
    expected_ids: List[int],
) -> bool:
    """
    Verify persisted audit archive integrity by hashing raw file bytes on disk
    and validating every JSONL record's ID sequence and count.
    """
    if not archive_file.exists():
        return False
    verify_hasher = hashlib.sha256()
    verified_ids: List[int] = []
    try:
        with archive_file.open("rb") as vf:
            for raw_line in vf:
                verify_hasher.update(raw_line)
                obj = json.loads(raw_line.decode("utf-8"))
                verified_ids.append(int(obj["id"]))
    except Exception:
        return False
    return (
        verify_hasher.hexdigest() == expected_sha256
        and verified_ids == expected_ids
        and len(verified_ids) == len(expected_ids)
    )


def archive_audit_logs(
    db: Session,
    *,
    older_than_days: int = 90,
    archive_dir: Optional[Path] = None,
    dry_run: bool = True,
    approve_delete: bool = False,
    batch_size: int = 500,
) -> Dict[str, Any]:
    """
    Archive audit logs older than `older_than_days` to a SHA-256-verified JSONL file.
    Streams in batches to a .tmp file, fsyncs, atomically renames to a unique filename,
    writes .sha256 and .meta.json manifests, verifies persisted bytes on disk, and
    deletes archived rows ONLY after verification succeeds AND `approve_delete=True`.
    """
    cutoff = _utc_cutoff(older_than_days)
    base_q = db.query(AuditLogRecord).filter(AuditLogRecord.timestamp < cutoff)
    eligible_count = int(base_q.count())

    if eligible_count == 0:
        return {
            "dry_run": dry_run,
            "older_than_days": older_than_days,
            "eligible_count": 0,
            "archived_count": 0,
            "deleted_count": 0,
            "verified": False,
            "archive_path": None,
            "manifest_path": None,
            "metadata_path": None,
            "sha256": None,
        }

    oldest_ts = base_q.with_entities(func.min(AuditLogRecord.timestamp)).scalar()
    newest_ts = base_q.with_entities(func.max(AuditLogRecord.timestamp)).scalar()

    if dry_run:
        return {
            "dry_run": True,
            "older_than_days": older_than_days,
            "eligible_count": eligible_count,
            "archived_count": 0,
            "deleted_count": 0,
            "verified": False,
            "oldest_eligible_at": _iso_or_none(oldest_ts),
            "newest_eligible_at": _iso_or_none(newest_ts),
            "archive_path": None,
            "manifest_path": None,
            "metadata_path": None,
            "sha256": None,
        }

    target_dir = Path(archive_dir) if archive_dir is not None else (
        settings.RETENTION_AUDIT_ARCHIVE_DIR
        if settings.RETENTION_AUDIT_ARCHIVE_DIR.is_absolute()
        else (settings.APP_DATA_DIR / "audit_archives")
    )
    target_dir.mkdir(parents=True, exist_ok=True)

    first_id = int(base_q.with_entities(func.min(AuditLogRecord.id)).scalar())
    last_id = int(base_q.with_entities(func.max(AuditLogRecord.id)).scalar())
    created_at = datetime.now(timezone.utc)
    stamp = created_at.strftime("%Y%m%dT%H%M%SZ")
    nonce = secrets.token_hex(4)
    stem = f"audit_archive_{stamp}_{first_id}_{last_id}_{nonce}"
    archive_file = target_dir / f"{stem}.jsonl"
    tmp_archive = target_dir / f"{stem}.jsonl.tmp"
    manifest_file = target_dir / f"{stem}.sha256"
    metadata_file = target_dir / f"{stem}.meta.json"

    hasher = hashlib.sha256()
    archived_ids: List[int] = []
    last_seen_id = 0
    try:
        with tmp_archive.open("wb") as fh:
            while True:
                batch_rows = (
                    base_q.filter(AuditLogRecord.id > last_seen_id, AuditLogRecord.id <= last_id)
                    .order_by(AuditLogRecord.id.asc())
                    .limit(max(1, batch_size))
                    .all()
                )
                if not batch_rows:
                    break
                for r in batch_rows:
                    payload = {
                        "id": r.id,
                        "timestamp": _iso_or_none(r.timestamp),
                        "vm_id": r.vm_id,
                        "vm_name": r.vm_name,
                        "vmx_path": r.vmx_path,
                        "action": r.action,
                        "mode": r.mode,
                        "status": r.status,
                        "execution_time_ms": r.execution_time_ms,
                        "error_message": r.error_message,
                        "client_ip": r.client_ip,
                        "details": r.details,
                    }
                    line_bytes = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
                    fh.write(line_bytes)
                    hasher.update(line_bytes)
                    archived_ids.append(r.id)
                    last_seen_id = r.id
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_archive, archive_file)
    except Exception:
        if tmp_archive.exists():
            try:
                tmp_archive.unlink()
            except OSError:
                pass
        raise

    expected_sha256 = hasher.hexdigest()
    tmp_manifest = target_dir / f"{stem}.sha256.tmp"
    tmp_manifest.write_text(f"{expected_sha256}  {archive_file.name}\n", encoding="utf-8")
    os.replace(tmp_manifest, manifest_file)

    meta_payload = {
        "archive_filename": archive_file.name,
        "sha256": expected_sha256,
        "record_count": len(archived_ids),
        "first_id": first_id,
        "last_id": last_id,
        "oldest_timestamp": _iso_or_none(oldest_ts),
        "newest_timestamp": _iso_or_none(newest_ts),
        "older_than_days": older_than_days,
        "created_at": created_at.isoformat(),
    }
    tmp_meta = target_dir / f"{stem}.meta.json.tmp"
    tmp_meta.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
    os.replace(tmp_meta, metadata_file)

    verified = verify_audit_archive(archive_file, expected_sha256, archived_ids)
    if not verified:
        raise RuntimeError("Audit archive verification failed; no database records were deleted.")

    deleted_count = 0
    if approve_delete:
        id_q = db.query(AuditLogRecord.id).filter(AuditLogRecord.id.in_(archived_ids))
        deleted_count = _delete_ids_in_batches(db, AuditLogRecord, id_q, batch_size=batch_size)

    return {
        "dry_run": False,
        "older_than_days": older_than_days,
        "eligible_count": eligible_count,
        "archived_count": len(archived_ids),
        "deleted_count": deleted_count,
        "verified": verified,
        "oldest_eligible_at": _iso_or_none(oldest_ts),
        "newest_eligible_at": _iso_or_none(newest_ts),
        "archive_path": str(archive_file),
        "manifest_path": str(manifest_file),
        "metadata_path": str(metadata_file),
        "sha256": expected_sha256,
    }
