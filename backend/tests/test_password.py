"""Regression coverage for bcrypt 5's strict input length handling."""
import bcrypt
import pytest

from backend.auth.password import PasswordTooLongError, hash_password, verify_password


@pytest.mark.parametrize("password", ["x" * 72, "ä" * 36])
def test_password_at_bcrypt_byte_limit_round_trips(password):
    hashed = hash_password(password)
    assert verify_password(password, hashed)
    assert not verify_password("different", hashed)


@pytest.mark.parametrize("password", ["x" * 73, "ä" * 37, "x" * 71 + "ä"])
def test_new_password_cannot_be_silently_truncated(password):
    with pytest.raises(PasswordTooLongError, match="72 UTF-8 bytes"):
        hash_password(password)


def test_legacy_long_password_still_verifies_even_at_a_split_utf8_sequence():
    password = "x" * 71 + "ä" + "suffix"
    # Recreate the exact byte input that bcrypt < 5 used for this password.
    legacy_hash = bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt(rounds=4)).decode("utf-8")
    assert verify_password(password, legacy_hash)
    assert not verify_password("y" + password[1:], legacy_hash)
