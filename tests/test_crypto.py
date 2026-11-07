import pytest
from cryptography.fernet import Fernet

from app.core.config import get_settings
from app.core.crypto import CryptoError, decrypt_secret, encrypt_secret


def test_round_trip_returns_the_original_secret():
    ciphertext = encrypt_secret("JBSWY3DPEHPK3PXP")

    assert ciphertext != "JBSWY3DPEHPK3PXP"
    assert decrypt_secret(ciphertext) == "JBSWY3DPEHPK3PXP"


def test_ciphertext_is_not_deterministic():
    assert encrypt_secret("same") != encrypt_secret("same")


def test_decrypt_with_another_key_fails(monkeypatch):
    ciphertext = encrypt_secret("JBSWY3DPEHPK3PXP")

    monkeypatch.setattr(
        get_settings(), "MFA_ENCRYPTION_KEY", Fernet.generate_key().decode()
    )

    with pytest.raises(CryptoError):
        decrypt_secret(ciphertext)


def test_decrypt_garbage_fails():
    with pytest.raises(CryptoError):
        decrypt_secret("not-a-fernet-token")


def test_missing_key_is_an_error(monkeypatch):
    monkeypatch.setattr(get_settings(), "MFA_ENCRYPTION_KEY", "")

    with pytest.raises(RuntimeError, match="no está configurada"):
        encrypt_secret("x")


def test_malformed_key_is_an_error(monkeypatch):
    monkeypatch.setattr(get_settings(), "MFA_ENCRYPTION_KEY", "short")

    with pytest.raises(RuntimeError, match="no es una clave Fernet válida"):
        encrypt_secret("x")
