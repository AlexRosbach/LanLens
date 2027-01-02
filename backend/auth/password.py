import bcrypt


MAX_PASSWORD_BYTES = 72


class PasswordTooLongError(ValueError):
    """A new local password exceeds bcrypt's UTF-8 byte limit."""


def validate_password_length(password: str) -> None:
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise PasswordTooLongError(f"Password must be at most {MAX_PASSWORD_BYTES} UTF-8 bytes")


def hash_password(password: str) -> str:
    validate_password_length(password)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    # bcrypt < 5 silently truncated inputs at 72 bytes. Preserve verification
    # of existing hashes; new passwords must pass validate_password_length.
    return bcrypt.checkpw(plain_password.encode("utf-8")[:MAX_PASSWORD_BYTES], hashed_password.encode("utf-8"))
