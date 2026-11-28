"""`evidence-desk init`, `--rotate-secret` and the .env secret file (D-27, D-29)."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from evidence_desk import cli
from evidence_desk.core.config import DEFAULT_SECRET, SECRET_KEY_ERROR, get_settings
from evidence_desk.core.envfile import (
    SECRET_KEY_ENV_VAR,
    SecretKeyOutcome,
    ensure_secret_key,
    read_secret_key,
)

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


@pytest.fixture(autouse=True)
def development_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.upper().startswith("EVIDENCE_DESK_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "development")
    monkeypatch.setenv("EVIDENCE_DESK_DATABASE_PATH", str(tmp_path / "cli.sqlite3"))
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _key_lines(path: Path) -> list[str]:
    return [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith(f"{SECRET_KEY_ENV_VAR}=")
    ]


# --- ensure_secret_key -------------------------------------------------------


def test_creates_env_file_with_a_random_key(tmp_path: Path) -> None:
    env = tmp_path / ".env"

    assert ensure_secret_key(env) is SecretKeyOutcome.CREATED_FILE

    key = read_secret_key(env)
    assert key is not None
    # token_urlsafe(48) encodes 48 random bytes as 64 URL-safe characters.
    assert len(key) == 64
    assert key != DEFAULT_SECRET
    assert _key_lines(env) == [f"{SECRET_KEY_ENV_VAR}={key}"]


def test_each_new_key_is_different(tmp_path: Path) -> None:
    first, second = tmp_path / "a.env", tmp_path / "b.env"
    ensure_secret_key(first)
    ensure_secret_key(second)

    assert read_secret_key(first) != read_secret_key(second)


@POSIX_ONLY
def test_new_env_file_is_private(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    ensure_secret_key(env)

    assert stat.S_IMODE(env.stat().st_mode) == 0o600


def test_never_overwrites_an_existing_key(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    original = f"# mine\n{SECRET_KEY_ENV_VAR}=keep-this-key\nEVIDENCE_DESK_LOG_LEVEL=DEBUG\n"
    env.write_text(original, encoding="utf-8")

    assert ensure_secret_key(env) is SecretKeyOutcome.KEPT_EXISTING
    assert env.read_text(encoding="utf-8") == original


@POSIX_ONLY
def test_keeping_an_existing_key_still_tightens_permissions(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(f"{SECRET_KEY_ENV_VAR}=keep-this-key\n", encoding="utf-8")
    env.chmod(0o644)

    ensure_secret_key(env)

    assert stat.S_IMODE(env.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "existing",
    [
        "EVIDENCE_DESK_LOG_LEVEL=DEBUG\n",
        "EVIDENCE_DESK_LOG_LEVEL=DEBUG",  # no trailing newline
        f"EVIDENCE_DESK_LOG_LEVEL=DEBUG\n{SECRET_KEY_ENV_VAR}=\n",
        f'EVIDENCE_DESK_LOG_LEVEL=DEBUG\n{SECRET_KEY_ENV_VAR}=""\n',
    ],
)
def test_adds_a_key_when_missing_or_empty_and_keeps_other_lines(
    tmp_path: Path, existing: str
) -> None:
    env = tmp_path / ".env"
    env.write_text(existing, encoding="utf-8")

    assert ensure_secret_key(env) is SecretKeyOutcome.ADDED_KEY

    lines = env.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "EVIDENCE_DESK_LOG_LEVEL=DEBUG"
    assert len(_key_lines(env)) == 1
    assert read_secret_key(env)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"{SECRET_KEY_ENV_VAR}=plain", "plain"),
        (f'{SECRET_KEY_ENV_VAR}="double"', "double"),
        (f"{SECRET_KEY_ENV_VAR}='single'", "single"),
        (f"export {SECRET_KEY_ENV_VAR} = spaced", "spaced"),
        (f"{SECRET_KEY_ENV_VAR}=value # comment", "value"),
        (f"{SECRET_KEY_ENV_VAR.lower()}=lower", "lower"),
    ],
)
def test_reads_common_env_file_forms(tmp_path: Path, line: str, expected: str) -> None:
    env = tmp_path / ".env"
    env.write_text(f"{line}\n", encoding="utf-8")

    assert read_secret_key(env) == expected
    assert ensure_secret_key(env) is SecretKeyOutcome.KEPT_EXISTING


def test_read_secret_key_of_missing_file_is_none(tmp_path: Path) -> None:
    assert read_secret_key(tmp_path / "absent.env") is None


def test_rotate_replaces_the_key_and_keeps_other_lines(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(
        f"A=1\n{SECRET_KEY_ENV_VAR}=old-key\nB=2\n{SECRET_KEY_ENV_VAR}=duplicate\n",
        encoding="utf-8",
    )

    assert ensure_secret_key(env, rotate=True) is SecretKeyOutcome.ROTATED

    new_key = read_secret_key(env)
    assert new_key not in {None, "old-key", "duplicate"}
    lines = env.read_text(encoding="utf-8").splitlines()
    assert lines == ["A=1", f"{SECRET_KEY_ENV_VAR}={new_key}", "B=2"]
    # The atomic write leaves no temporary file behind.
    assert sorted(path.name for path in tmp_path.iterdir()) == [".env"]


def test_rotate_without_an_env_file_creates_one(tmp_path: Path) -> None:
    env = tmp_path / ".env"

    assert ensure_secret_key(env, rotate=True) is SecretKeyOutcome.ROTATED
    assert read_secret_key(env)


# --- CLI ----------------------------------------------------------------------


def test_cli_init_creates_env_without_printing_the_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init"]) == 0

    key = read_secret_key(tmp_path / ".env")
    output = capsys.readouterr()
    assert key
    assert "Created .env" in output.out
    assert key not in output.out + output.err


def test_cli_init_keeps_an_existing_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    env = tmp_path / ".env"
    env.write_text(f"{SECRET_KEY_ENV_VAR}=existing\n", encoding="utf-8")

    assert cli.main(["init"]) == 0

    assert read_secret_key(env) == "existing"
    assert "was not changed" in capsys.readouterr().out


def test_cli_init_adds_a_missing_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    env = tmp_path / ".env"
    env.write_text("EVIDENCE_DESK_LOG_LEVEL=INFO\n", encoding="utf-8")

    assert cli.main(["init"]) == 0

    assert read_secret_key(env)
    assert "Added a new random secret key" in capsys.readouterr().out


def test_cli_init_warns_when_the_existing_key_is_the_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text(f"{SECRET_KEY_ENV_VAR}={DEFAULT_SECRET}\n", encoding="utf-8")

    assert cli.main(["init"]) == 0

    assert "--rotate-secret" in capsys.readouterr().err


def test_cli_rotate_secret_replaces_key_and_says_sessions_are_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = tmp_path / ".env"
    env.write_text(f"{SECRET_KEY_ENV_VAR}=old-key\n", encoding="utf-8")

    assert cli.main(["init", "--rotate-secret"]) == 0

    new_key = read_secret_key(env)
    output = capsys.readouterr()
    assert new_key
    assert new_key != "old-key"
    assert "sessions" in output.out
    assert "now invalid" in output.out
    assert new_key not in output.out + output.err
    assert "old-key" not in output.out + output.err


def test_cli_init_warns_when_the_environment_overrides_env_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_KEY_ENV_VAR, "from-the-shell")

    assert cli.main(["init"]) == 0

    err = capsys.readouterr().err
    assert "overrides" in err
    assert "from-the-shell" not in err


def test_cli_init_reports_an_unwritable_env_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").mkdir()

    assert cli.main(["init"]) == 1
    assert "Could not update .env" in capsys.readouterr().err


def test_other_commands_refuse_to_run_without_a_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init-db"]) == 1

    assert SECRET_KEY_ERROR in capsys.readouterr().err
    assert not (tmp_path / "cli.sqlite3").exists()


def test_other_commands_report_other_config_errors_generically(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_SESSION_TTL_SECONDS", "1")

    assert cli.main(["init-db"]) == 1
    assert "Invalid configuration." in capsys.readouterr().err


def test_init_then_init_db_works_in_development(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init"]) == 0
    get_settings.cache_clear()

    assert cli.main(["init-db"]) == 0

    assert (tmp_path / "cli.sqlite3").exists()
    assert "Database initialized" in capsys.readouterr().out
