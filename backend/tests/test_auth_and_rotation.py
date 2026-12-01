import pytest
from cryptography.fernet import Fernet
from app.core.auth import AuthenticatedUser
from app.core.crypto import FernetEncryptionProvider, set_encryption_provider
from app.services.credential_service import CredentialService


def test_credential_endpoints_require_authentication(client, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Auth-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Explicitly unauthenticated requests (empty headers to override default TestClient header)
    unauth_headers = {"Authorization": ""}

    # 1. Save credentials
    r1 = client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "secret": "pwd"},
        headers=unauth_headers,
    )
    assert r1.status_code == 401

    # 2. Get credentials
    r2 = client.get(f"/api/v1/vms/{vm_id}/ssh/credentials", headers=unauth_headers)
    assert r2.status_code == 401

    # 3. Delete credentials
    r3 = client.delete(f"/api/v1/vms/{vm_id}/ssh/credentials", headers=unauth_headers)
    assert r3.status_code == 401

    # 4. Test SSH connection
    r4 = client.post(f"/api/v1/vms/{vm_id}/ssh/test", headers=unauth_headers)
    assert r4.status_code == 401

    # 5. Issue terminal ticket
    r5 = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket", headers=unauth_headers)
    assert r5.status_code == 401


def test_credential_endpoints_require_authorization(client, viewer_auth, sample_storage):
    vmx_path = sample_storage / "Ubuntu22" / "Ubuntu22.vmx"
    reg_resp = client.post(
        "/api/v1/vms/register",
        json={"vmx_path": str(vmx_path), "name": "Perm-VM"},
    )
    vm_id = reg_resp.json()["id"]

    # Viewer token has only 'vm:read' and 'audit:read' permissions
    viewer_headers = viewer_auth["headers"]

    # 1. Save credentials forbidden
    r1 = client.post(
        f"/api/v1/vms/{vm_id}/ssh/credentials",
        json={"auth_type": "password", "username": "user", "port": 22, "secret": "pwd"},
        headers=viewer_headers,
    )
    assert r1.status_code == 403
    assert "ssh:credentials:write" in r1.json()["detail"]

    # 2. Get credentials forbidden
    r2 = client.get(f"/api/v1/vms/{vm_id}/ssh/credentials", headers=viewer_headers)
    assert r2.status_code == 403
    assert "ssh:credentials:read" in r2.json()["detail"]

    # 3. Delete credentials forbidden
    r3 = client.delete(f"/api/v1/vms/{vm_id}/ssh/credentials", headers=viewer_headers)
    assert r3.status_code == 403

    # 4. Test SSH forbidden
    r4 = client.post(f"/api/v1/vms/{vm_id}/ssh/test", headers=viewer_headers)
    assert r4.status_code == 403
    assert "ssh:test" in r4.json()["detail"]

    # 5. Issue ticket forbidden
    r5 = client.post(f"/api/v1/vms/{vm_id}/terminal/ticket", headers=viewer_headers)
    assert r5.status_code == 403
    assert "terminal:ticket" in r5.json()["detail"]


def test_key_rotation_preserves_access_to_old_version_credentials(test_db_session, sample_storage):
    # Setup VM
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    from app.models.orm import VMRecord
    vm = VMRecord(name="Rotate-VM", vmx_path=vmx_path, status="running")
    test_db_session.add(vm)
    test_db_session.commit()
    test_db_session.refresh(vm)

    key_v1 = Fernet.generate_key().decode()
    key_v2 = Fernet.generate_key().decode()

    # Phase 1: Application running on v1
    provider_v1 = FernetEncryptionProvider(key=key_v1, version="v1")
    service_v1 = CredentialService(db=test_db_session, crypto_provider=provider_v1)

    from app.models.domain import VMCredentialCreateRequest, SSHAuthType
    service_v1.save_credentials(
        vm_id=vm.id,
        req=VMCredentialCreateRequest(
            auth_type=SSHAuthType.PASSWORD,
            username="ubuntu_user",
            port=22,
            host_override="192.168.10.50",
            secret="original_secret_password_v1",
        ),
    )

    # Phase 2: Key rotation - new provider on v2 with fallback rotation_keys containing v1
    provider_v2 = FernetEncryptionProvider(
        key=key_v2,
        version="v2",
        rotation_keys={"v1": key_v1},
    )
    service_v2 = CredentialService(db=test_db_session, crypto_provider=provider_v2)

    # Decrypt credential created with v1 using rotated provider
    decrypted = service_v2.get_decrypted_credentials(vm_id=vm.id)
    assert decrypted["secret"] == "original_secret_password_v1"
    assert decrypted["username"] == "ubuntu_user"

    # Re-save with v2
    service_v2.save_credentials(
        vm_id=vm.id,
        req=VMCredentialCreateRequest(
            auth_type=SSHAuthType.PASSWORD,
            username="ubuntu_user",
            port=22,
            host_override="192.168.10.50",
            secret="new_secret_password_v2",
        ),
    )
    decrypted_v2 = service_v2.get_decrypted_credentials(vm_id=vm.id)
    assert decrypted_v2["secret"] == "new_secret_password_v2"


def test_encryption_persistence_across_restart(test_db_session, sample_storage):
    vmx_path = str(sample_storage / "Ubuntu22" / "Ubuntu22.vmx")
    from app.models.orm import VMRecord
    from app.models.domain import VMCredentialCreateRequest, SSHAuthType
    vm = VMRecord(name="Restart-VM", vmx_path=vmx_path, status="running")
    test_db_session.add(vm)
    test_db_session.commit()
    test_db_session.refresh(vm)

    master_key = Fernet.generate_key().decode()

    # Process 1
    p1 = FernetEncryptionProvider(key=master_key, version="v1")
    s1 = CredentialService(db=test_db_session, crypto_provider=p1)
    s1.save_credentials(
        vm_id=vm.id,
        req=VMCredentialCreateRequest(
            auth_type=SSHAuthType.PASSWORD,
            username="restart_user",
            port=22,
            host_override="192.168.10.50",
            secret="restart_secret_value",
        ),
    )

    # Process 2 (simulating fresh process startup with same master_key)
    p2 = FernetEncryptionProvider(key=master_key, version="v1")
    s2 = CredentialService(db=test_db_session, crypto_provider=p2)
    decrypted = s2.get_decrypted_credentials(vm_id=vm.id)
    assert decrypted["secret"] == "restart_secret_value"
