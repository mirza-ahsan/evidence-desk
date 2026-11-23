"""Create or rotate the secret key held in the local ``.env`` file (D-27, D-29).

The key itself is never printed or logged. New files are created with mode
0600 where the OS supports it, and every rewrite goes through a temporary file
and an atomic replace so a crash cannot leave a half-written ``.env``.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
from enum import StrEnum
from pathlib import Path

SECRET_KEY_ENV_VAR = "EVIDENCE_DESK_SECRET_KEY"  # noqa: S105 - a variable name
SECRET_KEY_BYTES = 48
ENV_FILE_MODE = 0o600

_KEY_LINE = re.compile(
    rf"^\s*(?:export\s+)?{SECRET_KEY_ENV_VAR}\s*=(?P<value>.*)$",
    re.IGNORECASE,
)


class SecretKeyOutcome(StrEnum):
    CREATED_FILE = "created_file"
    ADDED_KEY = "added_key"
    KEPT_EXISTING = "kept_existing"
    ROTATED = "rotated"


def generate_secret_key() -> str:
    return secrets.token_urlsafe(SECRET_KEY_BYTES)


def _line_value(line: str) -> str:
    match = _KEY_LINE.match(line)
    if match is None:
        return ""
    value = match.group("value").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    # Unquoted values may carry an inline comment, as python-dotenv allows.
    return value.split(" #", maxsplit=1)[0].strip()


def read_secret_key(env_path: Path) -> str | None:
    """Return the non-empty secret key stored in ``env_path``, if any."""
    if not env_path.is_file():
        return None
    for line in env_path.read_text(encoding="utf-8").splitlines():
        value = _line_value(line)
        if value:
            return value
    return None


def secret_key_in_process_environment() -> bool:
    """True when the key is set in the environment, which overrides ``.env``."""
    return any(name.upper() == SECRET_KEY_ENV_VAR for name in os.environ)


def ensure_secret_key(env_path: Path, *, rotate: bool = False) -> SecretKeyOutcome:
    """Make sure ``env_path`` holds a secret key.

    - No file: create it with a new random key.
    - File without a (non-empty) key: add one and keep every other line.
    - File with a key: keep it, unless ``rotate`` is set, in which case the key
      is replaced. An existing key is never overwritten without ``rotate``.
    """
    new_line = f"{SECRET_KEY_ENV_VAR}={generate_secret_key()}\n"
    if not env_path.exists():
        _write_new_file(env_path, new_line)
        return SecretKeyOutcome.ROTATED if rotate else SecretKeyOutcome.CREATED_FILE

    lines = env_path.read_text(encoding="utf-8").splitlines(keepends=True)
    key_indices = [index for index, line in enumerate(lines) if _KEY_LINE.match(line)]
    has_key = any(_line_value(lines[index]) for index in key_indices)
    if has_key and not rotate:
        _restrict_permissions(env_path)
        return SecretKeyOutcome.KEPT_EXISTING

    if key_indices:
        lines[key_indices[0]] = new_line
        for index in reversed(key_indices[1:]):
            del lines[index]
    else:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(new_line)
    _atomic_write(env_path, "".join(lines))
    return SecretKeyOutcome.ROTATED if rotate else SecretKeyOutcome.ADDED_KEY


def _write_new_file(path: Path, content: str) -> None:
    # O_EXCL: never follow or clobber a file that appeared in the meantime.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, ENV_FILE_MODE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
    _restrict_permissions(path)


def _atomic_write(path: Path, content: str) -> None:
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        _write_new_file(temporary, content)
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    _restrict_permissions(path)


def _restrict_permissions(path: Path) -> None:
    """Best effort: some platforms (Windows) ignore or reject POSIX modes."""
    with contextlib.suppress(OSError, NotImplementedError):
        path.chmod(ENV_FILE_MODE)
