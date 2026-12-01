import pytest
from sqlalchemy import text
from app.core.crypto import get_encryption_provider
from app.models.orm import VMCredentialRecord, VMRecord


def test_ssh_credentials_crud_and_zero_plaintext_leakage(client, test_db_session, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    # 1. Register a VM first
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "SSH-Test-VM"},
    )
    assert reg_resp.status_code == 201
    vm_id = reg_resp.json()["id"]

    # 2. Save Password Credentials
    secret_pw = "SuperSecurePassword987!"
    cred_payload = {
        "auth_type": "password",
        "username": "ubuntu",
        "port": 22,
        "host_override": "192.168.122.50",
        "secret": secret_pw,
    }

    create_resp = client.post(f"/api/v1/vms/{vm_id}/ssh/credentials", json=cred_payload)
    assert create_resp.status_code == 200
    cred_data = create_resp.json()

    # Zero plaintext leakage verification in API response
    assert "secret" not in cred_data
    assert "password" not in cred_data
    assert "passphrase" not in cred_data
    assert cred_data["username"] == "ubuntu"
    assert cred_data["port"] == 22
    assert cred_data["host_override"] == "192.168.122.50"
    assert cred_data["auth_type"] == "password"
    assert cred_data["key_version"] == "v1"

    # 3. Database Encryption Verification (Inspect raw SQLite row)
    raw_row = test_db_session.execute(
        text("SELECT encrypted_secret, encrypted_passphrase, key_version FROM vm_credentials WHERE vm_id = :vid"),
        {"vid": vm_id},
    ).fetchone()
    assert raw_row is not None
    db_enc_secret, db_enc_passphrase, db_ver = raw_row

    # Plaintext must never appear in raw database storage
    assert secret_pw not in db_enc_secret
    assert db_enc_passphrase is None
    assert db_ver == "v1"

    # Verify decryption roundtrip from raw DB row
    crypto = get_encryption_provider()
    assert crypto.decrypt(db_enc_secret, db_ver) == secret_pw

    # 4. Update credentials to Private Key with Passphrase
    sample_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA...\n-----END OPENSSH PRIVATE KEY-----"
    sample_passphrase = "my_key_passphrase"
    update_payload = {
        "auth_type": "private_key",
        "username": "admin",
        "port": 2222,
        "secret": sample_key,
        "passphrase": sample_passphrase,
    }
    update_resp = client.post(f"/api/v1/vms/{vm_id}/ssh/credentials", json=update_payload)
    assert update_resp.status_code == 200
    update_data = update_resp.json()

    assert "secret" not in update_data
    assert "passphrase" not in update_data
    assert update_data["username"] == "admin"
    assert update_data["port"] == 2222
    assert update_data["has_passphrase"] is True

    # Check updated DB row
    raw_updated = test_db_session.execute(
        text("SELECT encrypted_secret, encrypted_passphrase, key_version FROM vm_credentials WHERE vm_id = :vid"),
        {"vid": vm_id},
    ).fetchone()
    assert sample_key not in raw_updated[0]
    assert sample_passphrase not in raw_updated[1]
    assert crypto.decrypt(raw_updated[0], raw_updated[2]) == sample_key
    assert crypto.decrypt(raw_updated[1], raw_updated[2]) == sample_passphrase

    # 5. Get Credentials metadata via GET
    get_resp = client.get(f"/api/v1/vms/{vm_id}/ssh/credentials")
    assert get_resp.status_code == 200
    get_data = get_resp.json()
    assert "secret" not in get_data
    assert get_data["auth_type"] == "private_key"
    assert get_data["has_passphrase"] is True

    # 6. Audit Logging Verification
    audit_resp = client.get("/api/v1/audit/logs")
    assert audit_resp.status_code == 200
    audit_entries = audit_resp.json()
    actions = [e["action"] for e in audit_entries]
    assert "SSH_CREDENTIAL_CREATE" in actions
    assert "SSH_CREDENTIAL_UPDATE" in actions

    # Verify no secret leaked into audit log details or error messages
    for e in audit_entries:
        details_str = str(e.get("details", ""))
        assert secret_pw not in details_str
        assert sample_key not in details_str
        assert sample_passphrase not in details_str

    # 7. Delete credentials
    del_resp = client.delete(f"/api/v1/vms/{vm_id}/ssh/credentials")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    # Verify deleted
    get_after_del = client.get(f"/api/v1/vms/{vm_id}/ssh/credentials")
    assert get_after_del.status_code == 404


def test_ssh_credentials_validation_errors(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Validation-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Invalid port
    resp_invalid_port = client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 99999, "secret": "pw"},
    )
    assert resp_invalid_port.status_code in (400, 422)

    # Disallowed external IP override
    resp_invalid_host = client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "host_override": "8.8.8.8", "secret": "pw"},
    )
    assert resp_invalid_host.status_code == 400


def test_ssh_credentials_nonexistent_vm(client):
    resp = client.get("/api/v1/vms/99999/ssh/credentials")
    assert resp.status_code == 404

    resp2 = client.post(
        "/api/v1/vms/99999/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "secret": "pw"},
    )
    assert resp2.status_code == 404

    resp3 = client.delete("/api/v1/vms/99999/ssh/credentials")
    assert resp3.status_code == 404
