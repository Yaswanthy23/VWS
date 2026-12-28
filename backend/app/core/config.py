import json
from pathlib import Path
from typing import List, Optional, Union
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent
_PROJECT_ROOT = _BACKEND_ROOT.parent


def resolve_database_url(
    database_url: str,
    app_data_dir: Optional[Path] = None,
    backend_root: Path = _BACKEND_ROOT,
) -> str:
    """
    Resolve file-based SQLite DATABASE_URL deterministically relative to backend_root
    (never Path.cwd()), preserving existing deployments and creating parent dirs safely.
    """
    if not database_url.startswith("sqlite:///"):
        return database_url
    raw_path = database_url[len("sqlite:///"):]
    if raw_path == ":memory:" or not raw_path:
        return database_url
    db_path = Path(raw_path)
    if not db_path.is_absolute():
        if raw_path.startswith("./data/") or raw_path.startswith(".\\data\\") or raw_path.startswith("data/") or raw_path.startswith("data\\"):
            rel_under_data = Path(raw_path).parts[1:]
            base_data = app_data_dir if app_data_dir is not None else (backend_root / "data")
            db_path = base_data.joinpath(*rel_under_data) if rel_under_data else base_data
        else:
            db_path = backend_root / db_path
    resolved = db_path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{resolved.as_posix()}"


class Settings(BaseSettings):
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    DEBUG: bool = True

    # Deterministic application data directory (independent of Path.cwd())
    APP_DATA_DIR: Path = _BACKEND_ROOT / "data"

    # Database
    DATABASE_URL: str = "sqlite:///./data/mini_cloud.db"

    # Hypervisor
    VMRUN_PATH: str = ""
    VDISKMANAGER_PATH: str = ""

    # VM Search and Allowed Directories (portable defaults based on user home & repo root)
    VM_SEARCH_PATHS: List[Path] = [
        Path.home() / "Documents" / "Virtual Machines",
        _PROJECT_ROOT / "vms_storage",
    ]
    ALLOWED_VM_DIRECTORIES: List[Path] = [
        Path.home() / "Documents" / "Virtual Machines",
        _PROJECT_ROOT / "vms_storage",
    ]
    ALLOWED_ISO_DIRECTORIES: List[Path] = [
        Path.home() / "Downloads",
        _PROJECT_ROOT / "isos",
        _PROJECT_ROOT / "vms_storage",
    ]
    IMAGE_STORAGE_DIR: Path = _PROJECT_ROOT / "images_storage"
    ALLOWED_IMAGE_DIRECTORIES: List[Path] = [
        _PROJECT_ROOT / "images_storage",
    ]

    # Operation-specific timeouts in seconds
    COMMAND_TIMEOUT_SECONDS: int = 30
    DISK_CREATE_TIMEOUT_SECONDS: int = 120
    IMAGE_CLONE_TIMEOUT_SECONDS: int = 300
    START_TIMEOUT_SECONDS: int = 30
    GRACEFUL_STOP_TIMEOUT_SECONDS: int = 60
    HARD_STOP_TIMEOUT_SECONDS: int = 15
    GRACEFUL_RESTART_TIMEOUT_SECONDS: int = 60
    HARD_RESET_TIMEOUT_SECONDS: int = 15
    SUSPEND_TIMEOUT_SECONDS: int = 30
    STATUS_QUERY_TIMEOUT_SECONDS: int = 10

    # Ubuntu Autoinstall & Seed ISO (P5 Stage 1)
    AUTOINSTALL_BOOT_TIMEOUT_SECONDS: int = 300
    AUTOINSTALL_INSTALL_TIMEOUT_SECONDS: int = 1800
    AUTOINSTALL_VERIFY_TIMEOUT_SECONDS: int = 300
    AUTOINSTALL_SEED_ISO_FILENAME: str = "seed.iso"
    AUTOINSTALL_CLEANUP_TEMP_FILES: bool = True
    AUTOINSTALL_ISO_CACHE_DIR: Path = _PROJECT_ROOT / "isos" / ".autoinstall_cache"

    # SSH & Terminal Security
    ENCRYPTION_KEY: str = ""
    ROTATION_ENCRYPTION_KEYS: str = ""
    SSH_KNOWN_HOSTS_FILE: Path = Path("data/ssh/known_hosts")
    SSH_CONNECT_TIMEOUT_SECONDS: int = 10
    TERMINAL_TICKET_TTL_SECONDS: int = 60
    TERMINAL_IDLE_TIMEOUT_SECONDS: int = 900
    TERMINAL_MAX_SESSIONS_PER_VM: int = 0
    TERMINAL_MAX_SESSIONS_PER_USER: int = 0
    AUTH_ENABLED: bool = True
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    ALLOWED_VM_CIDRS: List[str] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]

    # Initial Admin Bootstrap (F5.1 Stage 1)
    INITIAL_ADMIN_USERNAME: Optional[str] = None
    INITIAL_ADMIN_PASSWORD: Optional[str] = None

    # JWT Authentication & Session Infrastructure (F5.1 Stage 2)
    AUTH_SECRET_KEY: str = ""
    AUTH_TOKEN_EXPIRE_MINUTES: int = 720  # 12 hours
    AUTH_TOKEN_ISSUER: str = "mini-cloud"
    AUTH_TOKEN_AUDIENCE: str = "mini-cloud-client"

    # Login Rate Limiting (F5.1 Stage 3)
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 900  # 15 minutes
    LOGIN_RATE_LIMIT_LOCKOUT_SECONDS: int = 900  # 15 minutes

    # Phase E: Remote Antigravity OAuth 2.1 + DCR
    OAUTH_ISSUER_URL: Optional[str] = None
    MCP_RESOURCE_URL: Optional[str] = None
    OAUTH_REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    DCR_RATE_LIMIT_MAX: int = 10
    DCR_RATE_LIMIT_WINDOW_SECONDS: int = 300

    # Database Retention, SQLite Maintenance & Log Rotation
    RETENTION_ENABLED: bool = True
    RETENTION_INTERVAL_HOURS: int = 24
    RETENTION_INITIAL_DELAY_SECONDS: int = 300
    RETENTION_BATCH_SIZE: int = 500
    RETENTION_SESSION_DAYS: int = 7
    RETENTION_LOGIN_ATTEMPT_DAYS: int = 7
    RETENTION_OAUTH_CODE_HOURS: int = 24
    RETENTION_OAUTH_REFRESH_TOKEN_DAYS: int = 30
    RETENTION_AUDIT_ONLINE_DAYS: int = 90
    RETENTION_AUDIT_ARCHIVE_DIR: Path = Path("data/audit_archives")
    SQLITE_WAL_ENABLED: bool = True
    SQLITE_BUSY_TIMEOUT_MS: int = 5000
    LOG_FILE_PATH: Optional[Path] = None
    LOG_MAX_BYTES: int = 10 * 1024 * 1024
    LOG_BACKUP_COUNT: int = 5

    model_config = SettingsConfigDict(
        env_file=(".env", str(Path(__file__).resolve().parent.parent.parent / ".env")),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @field_validator("APP_DATA_DIR", mode="before")
    @classmethod
    def resolve_app_data_dir(cls, v: Union[str, Path]) -> Path:
        p = Path(v)
        if not p.is_absolute():
            p = _BACKEND_ROOT / p
        return p.resolve()

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            v_trimmed = v.strip()
            if v_trimmed.startswith("[") and v_trimmed.endswith("]"):
                try:
                    parsed = json.loads(v_trimmed)
                    return [str(item).strip().rstrip("/") for item in parsed if str(item).strip()]
                except Exception:
                    pass
            return [item.strip().rstrip("/") for item in v_trimmed.split(",") if item.strip()]
        elif isinstance(v, (list, tuple)):
            return [str(item).strip().rstrip("/") for item in v if str(item).strip()]
        return []

    @field_validator("ALLOWED_VM_DIRECTORIES", "VM_SEARCH_PATHS", "ALLOWED_ISO_DIRECTORIES", "ALLOWED_IMAGE_DIRECTORIES", mode="before")
    @classmethod
    def parse_allowed_directories(cls, v: Union[str, List[Union[str, Path]]]) -> List[Path]:
        if isinstance(v, str):
            v_trimmed = v.strip()
            if v_trimmed.startswith("[") and v_trimmed.endswith("]"):
                try:
                    parsed = json.loads(v_trimmed)
                    return [Path(item).resolve() for item in parsed if item]
                except Exception:
                    pass
            # Comma-separated fallback
            return [Path(item.strip()).resolve() for item in v_trimmed.split(",") if item.strip()]
        elif isinstance(v, (list, tuple)):
            return [Path(item).resolve() for item in v if item]
        return []

    @field_validator("AUTH_SECRET_KEY")
    @classmethod
    def validate_auth_secret_key(cls, v: str, info) -> str:
        if not v:
            return ""
        v_stripped = v.strip()
        encryption_key = info.data.get("ENCRYPTION_KEY", "")
        if encryption_key and v_stripped == encryption_key.strip():
            raise ValueError("AUTH_SECRET_KEY must not reuse ENCRYPTION_KEY.")
        return v_stripped


settings = Settings()
