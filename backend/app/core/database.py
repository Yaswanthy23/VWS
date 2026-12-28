from pathlib import Path
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from app.core.config import resolve_database_url, settings
from app.core.exceptions import MigrationError


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record):
    """Ensure SQLite enforces foreign key constraints and busy_timeout on every connection."""
    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        busy_ms = max(0, int(getattr(settings, "SQLITE_BUSY_TIMEOUT_MS", 5000)))
        cursor.execute(f"PRAGMA busy_timeout={busy_ms}")
        cursor.close()

# Resolve SQLite path deterministically relative to APP_DATA_DIR / backend root (never Path.cwd())
resolved_database_url = resolve_database_url(settings.DATABASE_URL, settings.APP_DATA_DIR)

connect_args = {"check_same_thread": False} if resolved_database_url.startswith("sqlite") else {}

engine = create_engine(
    resolved_database_url,
    connect_args=connect_args,
    echo=False,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency that provides a database session and closes it when done."""
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def migrate_db(target_engine=None):
    """
    Applies idempotent SQLite migrations.
    1. Checks if the 'vms' table exists.
    2. Inspects existing VMX paths for case-insensitive duplicates.
    3. If duplicates exist, stops migration and raises MigrationError without modifying data.
    4. If clean, creates the case-insensitive unique index 'uq_vms_vmx_path_nocase'.
    """
    eng = target_engine or engine
    if str(eng.url).startswith("sqlite"):
        with eng.connect() as conn:
            # Check if 'vms' table exists
            table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vms';")
            ).scalar()
            if not table_check:
                return

            # Check for existing case-insensitive duplicate paths
            dup_query = text(
                """
                SELECT id, name, vmx_path
                FROM vms
                WHERE lower(vmx_path) IN (
                    SELECT lower(vmx_path)
                    FROM vms
                    GROUP BY lower(vmx_path)
                    HAVING count(*) > 1
                )
                ORDER BY lower(vmx_path), id;
                """
            )
            duplicate_rows = conn.execute(dup_query).fetchall()
            if duplicate_rows:
                conflict_details = [
                    {"id": r[0], "name": r[1], "vmx_path": r[2]} for r in duplicate_rows
                ]
                raise MigrationError(
                    f"SQLite migration aborted: found {len(duplicate_rows)} case-insensitive duplicate VMX path(s) "
                    f"in 'vms' table. Existing records were not modified. Conflicting records: {conflict_details}. "
                    "Please resolve duplicates manually before applying case-insensitive uniqueness index.",
                    details={"conflicts": conflict_details},
                )

            # Safe to apply case-insensitive unique index
            conn.execute(
                text("CREATE UNIQUE INDEX IF NOT EXISTS uq_vms_vmx_path_nocase ON vms(vmx_path COLLATE NOCASE);")
            )

            # Check if vm_credentials table exists, if so ensure unique index on vm_id
            cred_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vm_credentials';")
            ).scalar()
            if cred_table_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_vm_credentials_vm_id ON vm_credentials(vm_id);")
                )

            # Check if vm_installations table exists, if so ensure unique index on vm_id
            # and add new columns (phase_detail, completed_at) if they don't exist
            install_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vm_installations';")
            ).scalar()
            if install_table_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_vm_installations_vm_id ON vm_installations(vm_id);")
                )
                # Idempotent: add phase_detail column if missing
                try:
                    conn.execute(text("ALTER TABLE vm_installations ADD COLUMN phase_detail TEXT;"))
                except Exception:
                    pass  # Column already exists
                # Idempotent: add completed_at column if missing
                try:
                    conn.execute(text("ALTER TABLE vm_installations ADD COLUMN completed_at DATETIME;"))
                except Exception:
                    pass  # Column already exists

            # Check if users table exists, ensure case-insensitive unique index on username
            users_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='users';")
            ).scalar()
            if users_table_check:
                # Check for existing case-insensitive duplicate usernames before applying index
                dup_users_query = text(
                    """
                    SELECT id, username
                    FROM users
                    WHERE lower(username) IN (
                        SELECT lower(username)
                        FROM users
                        GROUP BY lower(username)
                        HAVING count(*) > 1
                    )
                    ORDER BY lower(username), id;
                    """
                )
                duplicate_users = conn.execute(dup_users_query).fetchall()
                if duplicate_users:
                    conflict_details = [{"id": r[0], "username": r[1]} for r in duplicate_users]
                    raise MigrationError(
                        f"SQLite migration aborted: found {len(duplicate_users)} case-insensitive duplicate username(s) "
                        f"in 'users' table. Existing records were not modified. Conflicting records: {conflict_details}. "
                        "Please resolve duplicate usernames manually before applying case-insensitive index.",
                        details={"conflicts": conflict_details},
                    )
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_nocase ON users(username COLLATE NOCASE);")
                )

            # Check if user_sessions table exists, ensure indexes for token_id, user_id, expires_at
            sessions_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='user_sessions';")
            ).scalar()
            if sessions_table_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_user_sessions_token_id ON user_sessions(token_id);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_user_sessions_user_id ON user_sessions(user_id);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_user_sessions_expires_at ON user_sessions(expires_at);")
                )

            # Check if login_attempts table exists, ensure unique index on key
            attempts_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='login_attempts';")
            ).scalar()
            if attempts_table_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_login_attempts_key ON login_attempts(key);")
                )

            # Check if mcp_auth_codes table exists, ensure indexes and resource column
            mcp_codes_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mcp_auth_codes';")
            ).scalar()
            if mcp_codes_table_check:
                mcp_code_cols = {
                    row[1].lower()
                    for row in conn.execute(text("PRAGMA table_info(mcp_auth_codes);")).fetchall()
                }
                if "resource" not in mcp_code_cols:
                    conn.execute(text("ALTER TABLE mcp_auth_codes ADD COLUMN resource VARCHAR(512);"))
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_mcp_auth_codes_code_hash ON mcp_auth_codes(code_hash);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_mcp_auth_codes_user_id ON mcp_auth_codes(user_id);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_mcp_auth_codes_expires_at ON mcp_auth_codes(expires_at);")
                )

            # Ensure oauth_clients indexes and default vws-mcp-bridge client
            oauth_clients_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='oauth_clients';")
            ).scalar()
            if oauth_clients_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_clients_client_id ON oauth_clients(client_id);")
                )
                existing_bridge = conn.execute(
                    text("SELECT count(*) FROM oauth_clients WHERE client_id = 'vws-mcp-bridge';")
                ).scalar()
                if not existing_bridge:
                    conn.execute(
                        text(
                            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, grant_types_json, response_types_json, token_endpoint_auth_method, scope, is_active, created_at) "
                            "VALUES ('vws-mcp-bridge', 'VWS Local MCP Bridge', '[\"http://127.0.0.1/callback\"]', '[\"authorization_code\", \"refresh_token\"]', '[\"code\"]', 'none', 'vws:mcp', 1, CURRENT_TIMESTAMP);"
                        )
                    )

            # Ensure oauth_refresh_tokens indexes
            refresh_tokens_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='oauth_refresh_tokens';")
            ).scalar()
            if refresh_tokens_check:
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_refresh_tokens_hash ON oauth_refresh_tokens(token_hash);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_family ON oauth_refresh_tokens(family_id);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_session ON oauth_refresh_tokens(session_id);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_revoked_at ON oauth_refresh_tokens(revoked_at);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_rotated_at ON oauth_refresh_tokens(rotated_at);")
                )

            # Retention-supporting indexes for sessions, login attempts, and OAuth auth codes
            if sessions_table_check:
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_user_sessions_revoked_at ON user_sessions(revoked_at);")
                )
            if attempts_table_check:
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_login_attempts_last_attempt_at ON login_attempts(last_attempt_at);")
                )
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_login_attempts_blocked_until ON login_attempts(blocked_until);")
                )
            if mcp_codes_table_check:
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_mcp_auth_codes_used_at ON mcp_auth_codes(used_at);")
                )

            # Idempotent: add source_image_id column to vms if missing
            vms_cols = {
                row[1].lower()
                for row in conn.execute(text("PRAGMA table_info(vms);")).fetchall()
            }
            if "source_image_id" not in vms_cols:
                conn.execute(
                    text("ALTER TABLE vms ADD COLUMN source_image_id INTEGER REFERENCES machine_images(id) ON DELETE RESTRICT;")
                )
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_vms_source_image_id ON vms(source_image_id);")
            )

            # Idempotent: add storage measurement columns to vm_installations if missing
            inst_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vm_installations';")
            ).scalar()
            if inst_table_check:
                inst_cols = {
                    row[1].lower()
                    for row in conn.execute(text("PRAGMA table_info(vm_installations);")).fetchall()
                }
                for col_name, col_def in (
                    ("source_vmdk_bytes", "INTEGER"),
                    ("clone_initial_bytes", "INTEGER"),
                    ("clone_post_boot_bytes", "INTEGER"),
                    ("clone_ready_bytes", "INTEGER"),
                    ("seed_cleanup_pending", "BOOLEAN NOT NULL DEFAULT 0"),
                    ("seed_cleanup_error", "TEXT"),
                ):
                    if col_name not in inst_cols:
                        conn.execute(
                            text(f"ALTER TABLE vm_installations ADD COLUMN {col_name} {col_def};")
                        )

            # Check if machine_images table exists, ensure unique indexes
            images_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='machine_images';")
            ).scalar()
            if images_table_check:
                dup_img_paths = conn.execute(
                    text(
                        """
                        SELECT id, name, disk_path
                        FROM machine_images
                        WHERE lower(disk_path) IN (
                            SELECT lower(disk_path)
                            FROM machine_images
                            GROUP BY lower(disk_path)
                            HAVING count(*) > 1
                        )
                        ORDER BY lower(disk_path), id;
                        """
                    )
                ).fetchall()
                if dup_img_paths:
                    conflict_details = [
                        {"id": r[0], "name": r[1], "disk_path": r[2]} for r in dup_img_paths
                    ]
                    raise MigrationError(
                        f"SQLite migration aborted: found {len(dup_img_paths)} duplicate image disk_path(s) "
                        f"in 'machine_images' table: {conflict_details}.",
                        details={"conflicts": conflict_details},
                    )
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_machine_images_disk_path_nocase ON machine_images(disk_path COLLATE NOCASE);")
                )
                conn.execute(
                    text("CREATE UNIQUE INDEX IF NOT EXISTS uq_machine_images_name_version_nocase ON machine_images(name COLLATE NOCASE, image_version COLLATE NOCASE);")
                )

            builds_table_check = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='machine_image_builds';")
            ).scalar()
            if builds_table_check:
                conn.execute(
                    text("CREATE INDEX IF NOT EXISTS ix_machine_image_builds_status ON machine_image_builds(status);")
                )

            # Task 5: Additive migration for vms.ownership_status with conservative provenance classification
            vms_exists = conn.execute(
                text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vms';")
            ).scalar()
            if vms_exists:
                vms_cols = {
                    row[1].lower()
                    for row in conn.execute(text("PRAGMA table_info(vms);")).fetchall()
                }
                if "ownership_status" not in vms_cols:
                    conn.execute(
                        text(
                            "ALTER TABLE vms ADD COLUMN ownership_status VARCHAR(32) NOT NULL DEFAULT 'UNCLASSIFIED';"
                        )
                    )
                    has_installs = conn.execute(
                        text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vm_installations';")
                    ).scalar()
                    has_audits = conn.execute(
                        text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='audit_logs';")
                    ).scalar()
                    clauses = ["source_image_id IS NOT NULL"]
                    if has_installs:
                        clauses.append("id IN (SELECT vm_id FROM vm_installations)")
                    if has_audits:
                        audit_cols = {
                            row[1].lower()
                            for row in conn.execute(text("PRAGMA table_info(audit_logs);")).fetchall()
                        }
                        if "vmx_path" in audit_cols:
                            clauses.append(
                                "EXISTS ("
                                "SELECT 1 FROM audit_logs a "
                                "WHERE a.vm_id = vms.id "
                                "AND a.action = 'PROVISION' "
                                "AND a.status = 'success' "
                                "AND a.vm_id IS NOT NULL "
                                "AND a.vmx_path IS NOT NULL "
                                "AND trim(a.vmx_path) != '' "
                                "AND replace(trim(lower(a.vmx_path)), '/', '\\') = replace(trim(lower(vms.vmx_path)), '/', '\\')"
                                ")"
                            )
                    conn.execute(
                        text(
                            f"UPDATE vms SET ownership_status = 'VWS_MANAGED' WHERE {' OR '.join(clauses)};"
                        )
                    )

            conn.commit()



def init_db(target_engine=None):
    """Create all tables and apply idempotent migrations."""
    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)
    if str(eng.url).startswith("sqlite") and ":memory:" not in str(eng.url) and getattr(settings, "SQLITE_WAL_ENABLED", True):
        with eng.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL;"))
            conn.execute(text("PRAGMA synchronous=NORMAL;"))
            conn.commit()
    migrate_db(target_engine=eng)
