from datetime import datetime, timezone, timedelta
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.core.bootstrap import bootstrap_initial_admin
from app.core.database import Base, init_db
from app.core.exceptions import ConfigurationError, ValidationError
from app.core.password import hash_password, verify_password, needs_rehash
from app.models.domain import UserRole
from app.models.orm import UserRecord, SessionRecord, VMRecord, AuditLogRecord


def test_user_model_creation(test_db_session):
    """Test creating and retrieving a user record with all required fields."""
    user = UserRecord(
        username="OperatorUser",
        password_hash="$argon2id$v=19$m=65536,t=3,p=4$dummyhashvalue",
        role=UserRole.OPERATOR.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)

    assert user.id is not None
    assert user.username == "OperatorUser"
    assert user.role == "operator"
    assert user.is_active is True
    assert isinstance(user.created_at, datetime)
    assert isinstance(user.updated_at, datetime)


def test_case_insensitive_username_uniqueness(test_db_session):
    """Test that duplicate usernames with different cases violate uniqueness constraint."""
    user1 = UserRecord(
        username="AdminUser",
        password_hash="hash1",
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    test_db_session.add(user1)
    test_db_session.commit()

    user2 = UserRecord(
        username="adminuser",
        password_hash="hash2",
        role=UserRole.VIEWER.value,
        is_active=True,
    )
    test_db_session.add(user2)

    with pytest.raises(IntegrityError):
        test_db_session.commit()

    test_db_session.rollback()


def test_session_model_creation(test_db_session):
    """Test creating session records, foreign key relationships, and cascade delete."""
    user = UserRecord(
        username="session_test_user",
        password_hash="hash",
        role=UserRole.VIEWER.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()
    test_db_session.refresh(user)

    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=8)
    session = SessionRecord(
        user_id=user.id,
        token_id="jti-test-unique-token-id-12345",
        created_at=now,
        expires_at=expires,
        revoked_at=None,
    )
    test_db_session.add(session)
    test_db_session.commit()
    test_db_session.refresh(session)

    assert session.id is not None
    assert session.user_id == user.id
    assert session.token_id == "jti-test-unique-token-id-12345"
    assert session.user.username == "session_test_user"
    assert len(user.sessions) == 1

    # Verify cascade delete: deleting user removes associated sessions
    test_db_session.delete(user)
    test_db_session.commit()

    remaining_sessions = test_db_session.query(SessionRecord).filter_by(token_id="jti-test-unique-token-id-12345").all()
    assert len(remaining_sessions) == 0


def test_session_revocation_field(test_db_session):
    """Test that session revoked_at defaults to None and can be updated upon revocation."""
    user = UserRecord(
        username="revocation_test_user",
        password_hash="hash",
        role=UserRole.OPERATOR.value,
        is_active=True,
    )
    test_db_session.add(user)
    test_db_session.commit()

    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    session = SessionRecord(
        user_id=user.id,
        token_id="jti-revocation-check",
        expires_at=expires,
    )
    test_db_session.add(session)
    test_db_session.commit()
    test_db_session.refresh(session)

    assert session.revoked_at is None

    revocation_time = datetime.now(timezone.utc)
    session.revoked_at = revocation_time
    test_db_session.commit()
    test_db_session.refresh(session)

    assert session.revoked_at is not None


def test_idempotent_database_initialization(tmp_path):
    """Test that init_db() is completely idempotent and safe to call multiple times."""
    db_file = tmp_path / "idempotent_test.db"
    test_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})

    # Call init_db first time
    init_db(target_engine=test_engine)

    # Call init_db second time on existing populated schema
    init_db(target_engine=test_engine)

    # Call init_db third time
    init_db(target_engine=test_engine)

    # Verify tables and indexes exist
    with test_engine.connect() as conn:
        users_table = conn.execute(
            text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='users';")
        ).scalar()
        sessions_table = conn.execute(
            text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='user_sessions';")
        ).scalar()
        nocase_idx = conn.execute(
            text("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='uq_users_username_nocase';")
        ).scalar()

    assert users_table == 1
    assert sessions_table == 1
    assert nocase_idx == 1


def test_existing_database_compatibility(tmp_path):
    """Test that an existing legacy database (vms + audit_logs) is safely migrated without losing data."""
    db_file = tmp_path / "legacy_vms.db"
    legacy_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})

    # Create legacy tables manually without users or user_sessions
    with legacy_engine.connect() as conn:
        conn.execute(text("""
            CREATE TABLE vms (
                id INTEGER PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                vmx_path VARCHAR(1024) NOT NULL,
                status VARCHAR(50) NOT NULL DEFAULT 'stopped',
                description TEXT,
                cpus INTEGER DEFAULT 1,
                memory_mb INTEGER DEFAULT 1024,
                guest_os VARCHAR(100) DEFAULT 'other',
                created_at TIMESTAMP,
                updated_at TIMESTAMP
            );
        """))
        conn.execute(text("""
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY,
                timestamp TIMESTAMP,
                vm_id INTEGER,
                vm_name VARCHAR(255),
                vmx_path VARCHAR(1024),
                action VARCHAR(50) NOT NULL,
                mode VARCHAR(20),
                status VARCHAR(50) NOT NULL,
                execution_time_ms FLOAT,
                error_message TEXT,
                client_ip VARCHAR(50),
                details TEXT
            );
        """))
        conn.execute(text("""
            INSERT INTO vms (id, name, vmx_path, status)
            VALUES (1, 'Legacy VM 1', 'C:/vms/legacy1.vmx', 'running');
        """))
        conn.execute(text("""
            INSERT INTO audit_logs (id, action, status)
            VALUES (1, 'vm_start', 'success');
        """))
        conn.commit()

    # Now execute init_db on this legacy database
    init_db(target_engine=legacy_engine)

    # Verify original records are 100% intact
    Session = sessionmaker(bind=legacy_engine)
    with Session() as session:
        vm = session.query(VMRecord).filter_by(id=1).first()
        assert vm is not None
        assert vm.name == "Legacy VM 1"
        assert vm.status == "running"

        audit = session.query(AuditLogRecord).filter_by(id=1).first()
        assert audit is not None
        assert audit.action == "vm_start"

        # Verify new tables are fully functional
        user = UserRecord(username="migrated_admin", password_hash="pass", role="admin")
        session.add(user)
        session.commit()
        session.refresh(user)

        assert user.id is not None
        assert user.username == "migrated_admin"


def test_argon2id_hash_generation():
    """Test that password hashing generates standard Argon2id hashes with unique salts."""
    password = "SuperSecurePassword123!"
    hash1 = hash_password(password)
    hash2 = hash_password(password)

    # Format check: must begin with $argon2id$v=19$m=65536
    assert hash1.startswith("$argon2id$v=19$m=65536")
    assert hash2.startswith("$argon2id$v=19$m=65536")

    # Salt uniqueness: two hashes of the same password must be distinct
    assert hash1 != hash2


def test_correct_password_verification():
    """Test that correct password verification succeeds."""
    password = "CorrectHorseBatteryStaple#99"
    hashed = hash_password(password)

    assert verify_password(password, hashed) is True


def test_incorrect_password_rejection():
    """Test that incorrect passwords and corrupted hashes are safely rejected."""
    password = "ValidPassword123!"
    hashed = hash_password(password)

    assert verify_password("WrongPassword!", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password(password, "") is False
    assert verify_password(password, "$argon2id$v=19$invalid_corrupted_hash") is False
    assert verify_password(password, "not_even_an_argon_hash") is False


def test_empty_password_rejection():
    """Test that empty or whitespace-only passwords raise ValidationError upon hashing."""
    with pytest.raises(ValidationError):
        hash_password("")

    with pytest.raises(ValidationError):
        hash_password("   ")

    with pytest.raises(ValidationError):
        hash_password("\t\n")


def test_initial_administrator_creation(test_db_session):
    """Test bootstrapping initial admin user on an empty database."""
    admin = bootstrap_initial_admin(
        test_db_session,
        username="sysadmin",
        password="InitialAdminPassword2026!",
        require_credentials=True,
    )

    assert admin is not None
    assert admin.username == "sysadmin"
    assert admin.role == UserRole.ADMIN.value
    assert admin.is_active is True
    assert verify_password("InitialAdminPassword2026!", admin.password_hash) is True


def test_bootstrap_does_not_overwrite_existing_users(test_db_session):
    """Test that bootstrap is skipped when users table already contains records."""
    existing_user = UserRecord(
        username="existing_user",
        password_hash=hash_password("ExistingPass123!"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    test_db_session.add(existing_user)
    test_db_session.commit()

    result = bootstrap_initial_admin(
        test_db_session,
        username="new_admin",
        password="NewAdminPassword123!",
        require_credentials=True,
    )

    assert result is None
    users = test_db_session.query(UserRecord).all()
    assert len(users) == 1
    assert users[0].username == "existing_user"


def test_missing_bootstrap_credentials_fails_safely(test_db_session):
    """Test bootstrap behavior when credentials are unset or empty."""
    # When require_credentials=True, raises ConfigurationError
    with pytest.raises(ConfigurationError):
        bootstrap_initial_admin(
            test_db_session,
            username="",
            password="",
            require_credentials=True,
        )

    # When require_credentials=False, logs warning and returns None without creating users
    result = bootstrap_initial_admin(
        test_db_session,
        username="",
        password="",
        require_credentials=False,
    )
    assert result is None
    assert test_db_session.query(UserRecord).count() == 0


def test_bootstrap_validates_min_length(test_db_session):
    """Test that bootstrap enforces minimum username and password length requirements."""
    with pytest.raises(ValidationError):
        bootstrap_initial_admin(
            test_db_session,
            username="ad",  # < 3 chars
            password="ValidLongPassword123!",
            require_credentials=True,
        )

    with pytest.raises(ValidationError):
        bootstrap_initial_admin(
            test_db_session,
            username="valid_admin",
            password="short",  # < 8 chars
            require_credentials=True,
        )


def test_needs_rehash():
    """Test needs_rehash utility on valid and invalid hashes."""
    hashed = hash_password("ValidPass123!")
    assert needs_rehash(hashed) is False
    assert needs_rehash("") is False
    assert needs_rehash("corrupted") is True
