# VWS Database Retention, Audit Archival & SQLite Maintenance

## 1. Retention Policy Defaults

| Category | Table | Default Policy | Security Preservations |
|---|---|---|---|
| Expired / revoked sessions | `user_sessions` | Delete > **7 days** past `expires_at` or `revoked_at` | Preserves active sessions and any session still referenced by retained `oauth_refresh_tokens` |
| Stale login attempts | `login_attempts` | Delete > **7 days** past `last_attempt_at` | Preserves active lockout blocks (`blocked_until >= now`) |
| OAuth authorization codes | `mcp_auth_codes` | Delete > **24 hours** past `expires_at` or `used_at` | Preserves active unused PKCE codes |
| OAuth refresh tokens | `oauth_refresh_tokens` | Delete > **30 days** past `expires_at` or `revoked_at` | Preserves all tokens in any active `family_id` so replay/reuse detection remains effective |
| Audit logs | `audit_logs` | Retain online >= **90 days**; **never** auto-deleted | Requires SHA-256-verified archival + explicit admin approval before deletion |

> VWS never deletes VMX, VMDK, ISO, golden image, or VMware files during database retention.

---

## 2. Configuration Variables (`backend/.env`)

- `RETENTION_ENABLED=true` (set `false` to disable periodic scheduling)
- `RETENTION_INTERVAL_HOURS=24`
- `RETENTION_INITIAL_DELAY_SECONDS=300` (prevents destructive cleanup at startup)
- `RETENTION_BATCH_SIZE=500`
- `RETENTION_SESSION_DAYS=7`
- `RETENTION_LOGIN_ATTEMPT_DAYS=7`
- `RETENTION_OAUTH_CODE_HOURS=24`
- `RETENTION_OAUTH_REFRESH_TOKEN_DAYS=30`
- `RETENTION_AUDIT_ONLINE_DAYS=90`
- `RETENTION_AUDIT_ARCHIVE_DIR=data/audit_archives`
- `SQLITE_WAL_ENABLED=true`
- `SQLITE_BUSY_TIMEOUT_MS=5000`
- `LOG_FILE_PATH=` *(optional; default logs to `stdout` only; set a path to enable `RotatingFileHandler`)*
- `LOG_MAX_BYTES=10485760` (10 MB)
- `LOG_BACKUP_COUNT=5`

---

## 3. Scheduling Behavior

- Runs in FastAPI's `lifespan` via `RetentionScheduler` (`asyncio` + `asyncio.to_thread`), requiring no external scheduler dependency.
- Waits `RETENTION_INITIAL_DELAY_SECONDS` (default 300s) after startup before the first run, then repeats every `RETENTION_INTERVAL_HOURS` (default 24h).
- Protected by a non-blocking single-run lock (`_exec_lock`); concurrent runs are skipped.
- Designed for VWS's single-worker (`--workers 1`) SQLite deployment. If multi-process deployment is ever introduced, disable in-process scheduling (`RETENTION_ENABLED=false`) and invoke retention via a single external cron/Task Scheduler job.

---

## 4. Manual Dry-Run, Cleanup & Audit Archival Commands

All commands run from `<VWS_ROOT>\backend` using the backend `.venv` (or via Admin-only `/api/v1/system/retention/*` endpoints):

### Inspect Status & Dry-Run (CLI)
```powershell
<VWS_ROOT>\backend\.venv\Scripts\python.exe -c "import json; from app.core.database import SessionLocal; from app.services.retention_service import run_retention_cycle; db = SessionLocal(); print(json.dumps(run_retention_cycle(db, dry_run=True), indent=2)); db.close()"
```

### Execute Retention Manually (CLI)
```powershell
<VWS_ROOT>\backend\.venv\Scripts\python.exe -c "import json; from app.core.database import SessionLocal; from app.services.retention_service import run_retention_cycle; db = SessionLocal(); print(json.dumps(run_retention_cycle(db, dry_run=False), indent=2)); db.close()"
```

### Audit Log Archive Dry-Run & Verified Export
```powershell
# Dry-run archive preview (>90 days)
<VWS_ROOT>\backend\.venv\Scripts\python.exe -c "import json; from app.core.database import SessionLocal; from app.services.retention_service import archive_audit_logs; db = SessionLocal(); print(json.dumps(archive_audit_logs(db, older_than_days=90, dry_run=True), indent=2)); db.close()"

# Write & SHA-256 verify archive WITHOUT deleting online rows
<VWS_ROOT>\backend\.venv\Scripts\python.exe -c "import json; from app.core.database import SessionLocal; from app.services.retention_service import archive_audit_logs; db = SessionLocal(); print(json.dumps(archive_audit_logs(db, older_than_days=90, dry_run=False, approve_delete=False), indent=2)); db.close()"
```

### Admin HTTP API Endpoints (`admin` only, `system:retention`)
- `GET /api/v1/system/retention/status`
- `POST /api/v1/system/retention/run` (`{"dry_run": true}` or `{"dry_run": false, "confirm": true}`)
- `POST /api/v1/system/retention/audit-archive` (`{"older_than_days": 90, "dry_run": false, "approve_delete": false}`)
- `POST /api/v1/system/retention/vacuum` (`{"confirm": true}`)

---

## 5. SQLite Maintenance, Backup & Troubleshooting

- **Deleting rows vs. reclaiming disk space**: `DELETE` marks freed pages in SQLite's `freelist_count` so future inserts reuse them, but does not shrink the `.db` file on disk.
- **WAL & `PRAGMA optimize`**: VWS enables `journal_mode=WAL`, `busy_timeout=5000`, and runs `PRAGMA optimize` after retention cycles.
- **Manual `VACUUM`**: Never run automatically. Back up `mini_cloud.db` (plus `-wal`/`-shm` or use `sqlite3 .backup`) during a maintenance window, then run `POST /api/v1/system/retention/vacuum` with `{"confirm": true}`.
- **Disabling retention**: Set `RETENTION_ENABLED=false` in `backend/.env` and restart the backend.
- **Troubleshooting**: Check `GET /api/v1/system/retention/status` for `last_error` and `storage.freelist_count`. If `database is locked` occurs during heavy load, increase `SQLITE_BUSY_TIMEOUT_MS` or reduce `RETENTION_BATCH_SIZE`.
