"""Password hashing, opaque session tokens, and CSRF primitives."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Return an Argon2id hash. Raises ValueError for an empty password."""
    if not password:
        raise ValueError("password must not be empty")
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without leaking which part failed."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Return True when the stored Argon2 parameters are outdated."""
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def generate_token(nbytes: int = 32) -> str:
    """Generate a URL-safe opaque token for sessions or CSRF."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str, secret_key: str) -> str:
    """Return HMAC-SHA256(secret_key, token) as hex, for server-side storage (D-28).

    Keying the digest means a copied database alone cannot be used to match
    tokens, and rotating the secret invalidates every stored session.
    """
    return hmac.new(secret_key.encode("utf-8"), token.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    """Compare two strings without leaking length-dependent timing."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def generate_csrf_token() -> str:
    return generate_token(32)
