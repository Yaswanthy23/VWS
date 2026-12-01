import pytest
from cryptography.fernet import Fernet
from app.core.crypto import (
    FernetEncryptionProvider,
    InvalidKeyError,
    EncryptionError,
    DecryptionError,
)


def test_crypto_roundtrip_and_versioning():
    key = Fernet.generate_key().decode()
    provider = FernetEncryptionProvider(key=key, version="v1")

    plaintext = "super_secret_ssh_password_123!"
    ciphertext, version = provider.encrypt(plaintext)

    assert version == "v1"
    assert ciphertext != plaintext
    assert len(ciphertext) > len(plaintext)

    decrypted = provider.decrypt(ciphertext, version)
    assert decrypted == plaintext


def test_crypto_tampering_raises_decryption_error():
    key = Fernet.generate_key().decode()
    provider = FernetEncryptionProvider(key=key, version="v1")

    ciphertext, version = provider.encrypt("sensitive_private_key_data")

    # Tamper with ciphertext
    tampered = ciphertext[:-4] + "AAAA"
    with pytest.raises(DecryptionError, match="corrupted ciphertext or invalid key"):
        provider.decrypt(tampered, version)


def test_crypto_invalid_key_on_init():
    with pytest.raises(InvalidKeyError):
        FernetEncryptionProvider(key="")

    with pytest.raises(InvalidKeyError):
        FernetEncryptionProvider(key="not-a-valid-base64-key")

    with pytest.raises(InvalidKeyError):
        FernetEncryptionProvider(key="short_key")


def test_crypto_persistence_across_provider_instances():
    # Simulates application restart: new provider instance created with same key
    key = Fernet.generate_key().decode()

    provider1 = FernetEncryptionProvider(key=key, version="v1")
    ciphertext, version = provider1.encrypt("persisted_credential")

    provider2 = FernetEncryptionProvider(key=key, version="v1")
    decrypted = provider2.decrypt(ciphertext, version)
    assert decrypted == "persisted_credential"


def test_crypto_wrong_key_fails():
    key1 = Fernet.generate_key().decode()
    key2 = Fernet.generate_key().decode()

    provider1 = FernetEncryptionProvider(key=key1, version="v1")
    provider2 = FernetEncryptionProvider(key=key2, version="v1")

    ciphertext, version = provider1.encrypt("secret")
    with pytest.raises(DecryptionError):
        provider2.decrypt(ciphertext, version)


def test_crypto_key_rotation():
    key_v1 = Fernet.generate_key().decode()
    key_v2 = Fernet.generate_key().decode()

    # Provider v1 with old key
    provider_v1 = FernetEncryptionProvider(key=key_v1, version="v1")
    ciphertext_v1, ver1 = provider_v1.encrypt("rotate_me")
    assert ver1 == "v1"

    # Provider v2 with primary v2 and fallback rotation_keys containing v1
    provider_v2 = FernetEncryptionProvider(
        key=key_v2,
        version="v2",
        rotation_keys={"v1": key_v1},
    )

    # Provider v2 can decrypt older v1 data
    assert provider_v2.decrypt(ciphertext_v1, "v1") == "rotate_me"

    # Rotate re-encrypts to v2
    ciphertext_v2, ver2 = provider_v1.rotate(ciphertext_v1, "v1", provider_v2)
    assert ver2 == "v2"
    assert provider_v2.decrypt(ciphertext_v2, "v2") == "rotate_me"
