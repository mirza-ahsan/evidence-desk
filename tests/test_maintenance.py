"""Tests for backup, restore and demo seeding (S13, issue #33).

Every test runs against ``tmp_path`` and never touches the repository's real
``var/`` directory.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from evidence_desk import cli
from evidence_desk.core.config import Settings, get_settings
from evidence_desk.db.database import Database
from evidence_desk.engine.hashing import sha256_file
from evidence_desk.main import create_app
from evidence_desk.repositories.cases import list_cases
from evidence_desk.repositories.manifests import list_case_manifests
from evidence_desk.services.auth import AuthService
from evidence_desk.services.maintenance import (
    BACKUP_DB_FILENAME,
    BACKUP_MANIFEST_FILENAME,
    BACKUP_UPLOADS_DIRNAME,
    DEMO_CASES,
    create_backup,
    restore_backup,
    seed_demo,
    verify_backup,
)
from tests.conftest import csrf_token, login

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
TEST_SECRET = "test-maintenance-secret-key-value-not-prod"
ADMIN_PW = "AdminCorrectHorseBattery1"
ANALYST_PW = "AnalystCorrectHorseBattery2"
ANALYST2_PW = "AnalystTwoCorrectHorseBat3"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Point all CLI and Settings paths strictly inside ``tmp_path``."""
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.upper().startswith("EVIDENCE_DESK_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("EVIDENCE_DESK_ENVIRONMENT", "test")
    monkeypatch.setenv("EVIDENCE_DESK_SECRET_KEY", TEST_SECRET)
    monkeypatch.setenv(
        "EVIDENCE_DESK_DATABASE_PATH", str(tmp_path / "var" / "evidence-desk.sqlite3")
    )
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(tmp_path / "var" / "uploads"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _settings_for(root: Path) -> Settings:
    return Settings(
        environment="test",
        secret_key=SecretStr(TEST_SECRET),
        database_path=root / "evidence-desk.sqlite3",
        upload_dir=root / "uploads",
        session_cookie_secure=False,
        log_level="WARNING",
    )


def _point_cli_env(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setenv("EVIDENCE_DESK_DATABASE_PATH", str(root / "evidence-desk.sqlite3"))
    monkeypatch.setenv("EVIDENCE_DESK_UPLOAD_DIR", str(root / "uploads"))
    get_settings.cache_clear()


def _passwords(monkeypatch: pytest.MonkeyPatch, *values: str) -> None:
    answers = iter(values)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": next(answers))


def _table_snapshot(db_path: Path) -> dict[str, list[tuple[object, ...]]]:
    tables = (
        "users",
        "cases",
        "manifests",
        "evidence",
        "artifacts",
        "events",
        "notes",
        "analysis_results",
        "rule_matches",
        "settings",
        "audit_events",
    )
    snapshot: dict[str, list[tuple[object, ...]]] = {}
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        for table in tables:
            order_col = "key" if table == "settings" else "id"
            rows = conn.execute(
                f"SELECT * FROM {table} ORDER BY {order_col}"  # noqa: S608 - fixed test tables
            ).fetchall()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


def _populate_live_app(var_dir: Path) -> tuple[str, str]:
    """Create users, a case, a manifest, a verified upload and a note through the app."""
    settings = _settings_for(var_dir)
    app = create_app(settings)
    with TestClient(app) as client:
        auth: AuthService = app.state.auth_service
        auth.create_user(username="admin", password=ADMIN_PW, role="admin")
        analyst = auth.create_user(username="analyst", password=ANALYST_PW, role="analyst")

        assert login(client, "analyst", ANALYST_PW).status_code == 303
        token = csrf_token(client)
        create_resp = client.post(
            "/cases",
            data={"title": "Backup round-trip case", "csrf_token": token},
            follow_redirects=False,
        )
        assert create_resp.status_code == 303
        case_number = create_resp.headers["location"].rsplit("/", 1)[-1]

        # Register the manifest via Admin web form (separation of duties).
        client.post("/logout", data={"csrf_token": csrf_token(client)}, follow_redirects=False)
        assert login(client, "admin", ADMIN_PW).status_code == 303
        manifest_bytes = (
            FIXTURES_DIR / "manifests" / "normal-01-student.manifest.json"
        ).read_bytes()
        reg_resp = client.post(
            f"/cases/{case_number}/manifests",
            data={"csrf_token": csrf_token(client)},
            files={
                "manifest": ("normal-01-student.manifest.json", manifest_bytes, "application/json")
            },
            follow_redirects=False,
        )
        assert reg_resp.status_code == 303

        # Upload the matching artifact and add a case note as the owning Analyst.
        client.post("/logout", data={"csrf_token": csrf_token(client)}, follow_redirects=False)
        assert login(client, "analyst", ANALYST_PW).status_code == 303
        with app.state.database.connect() as conn:
            cases = list_cases(conn, analyst.id)
            assert len(cases) == 1
            case_id = int(
                conn.execute(
                    "SELECT id FROM cases WHERE case_number = ?", (case_number,)
                ).fetchone()["id"]
            )
            manifests = list_case_manifests(conn, case_id)
            manifest_id = str(manifests[0]["id"])

        artifact_bytes = (FIXTURES_DIR / "normal" / "normal-01-student.json").read_bytes()
        upload_resp = client.post(
            f"/cases/{case_number}/evidence",
            data={"manifest_id": manifest_id, "csrf_token": csrf_token(client)},
            files={"artifact": ("normal-01-student.json", artifact_bytes, "application/json")},
            follow_redirects=False,
        )
        assert upload_resp.status_code == 303

        note_text = "Verified backup round-trip note."
        note_resp = client.post(
            f"/cases/{case_number}/notes",
            data={"body": note_text, "csrf_token": csrf_token(client)},
            follow_redirects=False,
        )
        assert note_resp.status_code == 303

    return case_number, note_text


def _single_backup_dir(backups_root: Path) -> Path:
    dirs = [entry for entry in backups_root.iterdir() if entry.is_dir()]
    assert len(dirs) == 1
    return dirs[0]


# --- Backup and restore round trip -------------------------------------------


def test_backup_then_restore_round_trip_preserves_data_and_app_starts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source_var = tmp_path / "source_var"
    case_number, note_text = _populate_live_app(source_var)
    original_snapshot = _table_snapshot(source_var / "evidence-desk.sqlite3")
    original_uploads = {
        path.name: path.read_bytes()
        for path in (source_var / "uploads").iterdir()
        if path.is_file()
    }
    assert len(original_uploads) == 1

    _point_cli_env(monkeypatch, source_var)
    backups_root = tmp_path / "backups"
    assert cli.main(["backup", str(backups_root)]) == 0
    backup_out = capsys.readouterr()
    assert "Backup created at" in backup_out.out
    assert ".env" in backup_out.out
    assert "separately" in backup_out.out
    assert TEST_SECRET not in backup_out.out + backup_out.err

    backup_dir = _single_backup_dir(backups_root)
    manifest = json.loads((backup_dir / BACKUP_MANIFEST_FILENAME).read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "1"
    listed_paths = {item["path"] for item in manifest["files"]}
    expected_upload_name = next(iter(original_uploads))
    assert listed_paths == {BACKUP_DB_FILENAME, f"{BACKUP_UPLOADS_DIRNAME}/{expected_upload_name}"}
    for item in manifest["files"]:
        file_path = backup_dir / Path(*item["path"].split("/"))
        assert file_path.stat().st_size == item["size_bytes"]
        assert sha256_file(file_path) == item["sha256"]

    # Restore into a completely fresh target directory.
    restored_var = tmp_path / "restored_var"
    _point_cli_env(monkeypatch, restored_var)
    assert cli.main(["restore", str(backup_dir)]) == 0
    restore_out = capsys.readouterr().out
    assert "Restored database" in restore_out
    assert "Next steps:" in restore_out
    assert "login" in restore_out.lower()
    assert "case page" in restore_out.lower()
    assert "audit" in restore_out.lower()

    assert _table_snapshot(restored_var / "evidence-desk.sqlite3") == original_snapshot
    restored_uploads = {
        path.name: path.read_bytes()
        for path in (restored_var / "uploads").iterdir()
        if path.is_file()
    }
    assert restored_uploads == original_uploads

    # Start the FastAPI app on the restored database and verify login, case page and audit view.
    restored_app = create_app(_settings_for(restored_var))
    with TestClient(restored_app) as client:
        assert client.get("/healthz").status_code == 200

        assert login(client, "analyst", ANALYST_PW).status_code == 303
        case_page = client.get(f"/cases/{case_number}")
        assert case_page.status_code == 200
        assert "Backup round-trip case" in case_page.text
        assert note_text in case_page.text

        client.post("/logout", data={"csrf_token": csrf_token(client)}, follow_redirects=False)
        assert login(client, "admin", ADMIN_PW).status_code == 303
        audit_page = client.get("/admin/audit")
        assert audit_page.status_code == 200
        assert "evidence.upload" in audit_page.text
        assert "note.create" in audit_page.text


def test_backup_excludes_env_files_and_tmp_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    var_dir = tmp_path / "var"
    settings = _settings_for(var_dir)
    settings.ensure_directories()
    Database(settings.database_path).initialize()

    # Place .env files in CWD, var/, and uploads/, plus .tmp files inside uploads/.
    (tmp_path / ".env").write_text(f"EVIDENCE_DESK_SECRET_KEY={TEST_SECRET}\n", encoding="utf-8")
    (var_dir / ".env").write_text(f"EVIDENCE_DESK_SECRET_KEY={TEST_SECRET}\n", encoding="utf-8")
    (settings.upload_dir / ".env").write_text(
        f"EVIDENCE_DESK_SECRET_KEY={TEST_SECRET}\n", encoding="utf-8"
    )
    (settings.upload_dir / ".env.local").write_text("SECRET=never\n", encoding="utf-8")
    tmp_upload_dir = settings.upload_dir / ".tmp"
    (tmp_upload_dir / "nested").mkdir(parents=True)
    (tmp_upload_dir / "in-flight.part").write_bytes(b"partial upload")
    (tmp_upload_dir / "nested" / "orphan.part").write_bytes(b"nested partial")
    (settings.upload_dir / "verified-artifact.json").write_text('{"ok":true}\n', encoding="utf-8")

    _point_cli_env(monkeypatch, var_dir)
    backups_root = tmp_path / "backups"
    assert cli.main(["backup", str(backups_root)]) == 0
    output = capsys.readouterr()
    assert TEST_SECRET not in output.out + output.err

    backup_dir = _single_backup_dir(backups_root)
    all_backed_up = {
        path.relative_to(backup_dir).as_posix() for path in backup_dir.rglob("*") if path.is_file()
    }
    assert all_backed_up == {
        BACKUP_DB_FILENAME,
        BACKUP_MANIFEST_FILENAME,
        f"{BACKUP_UPLOADS_DIRNAME}/verified-artifact.json",
    }
    manifest_text = (backup_dir / BACKUP_MANIFEST_FILENAME).read_text(encoding="utf-8")
    assert ".env" not in manifest_text
    assert ".tmp" not in manifest_text
    assert TEST_SECRET not in manifest_text


def test_backup_handles_open_wal_connection_and_same_second_timestamps(tmp_path: Path) -> None:
    var_dir = tmp_path / "var"
    settings = _settings_for(var_dir)
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()
    AuthService(database, settings).create_user(username="admin", password=ADMIN_PW, role="admin")

    fixed_now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
    backups_root = tmp_path / "backups"
    with database.connect() as active_conn:
        assert active_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        first = create_backup(settings, backups_root, clock=lambda: fixed_now)
        second = create_backup(settings, backups_root, clock=lambda: fixed_now)

    assert first.backup_dir.name == "20261129T120000Z"
    assert second.backup_dir.name == "20261129T120000Z-1"
    verify_backup(first.backup_dir)
    verify_backup(second.backup_dir)


def test_backup_refuses_missing_db_and_invalid_destinations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    var_dir = tmp_path / "empty_var"
    _point_cli_env(monkeypatch, var_dir)
    backups_root = tmp_path / "backups"

    assert cli.main(["backup", str(backups_root)]) == 1
    assert "not found" in capsys.readouterr().err.lower()
    assert not backups_root.exists()

    # Create DB, then try backing up to an existing regular file and inside upload_dir.
    settings = _settings_for(var_dir)
    settings.ensure_directories()
    Database(settings.database_path).initialize()

    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    assert cli.main(["backup", str(not_a_dir)]) == 1
    assert "not a directory" in capsys.readouterr().err.lower()

    inside_uploads = settings.upload_dir / "nested-backup"
    assert cli.main(["backup", str(inside_uploads)]) == 1
    assert "upload directory" in capsys.readouterr().err.lower()


# --- Restore validation and --force safety -----------------------------------


def _create_sample_backup(tmp_path: Path, name: str = "src") -> tuple[Path, Path]:
    source_var = tmp_path / f"{name}_var"
    settings = _settings_for(source_var)
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()
    AuthService(database, settings).create_user(username="admin", password=ADMIN_PW, role="admin")
    (settings.upload_dir / "sample.json").write_bytes(b'{"artifact":"backup-version"}\n')
    result = create_backup(settings, tmp_path / f"{name}_backups")
    return result.backup_dir, source_var


def _create_sentinel_target(target_var: Path) -> dict[str, list[tuple[object, ...]]]:
    settings = _settings_for(target_var)
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()
    AuthService(database, settings).create_user(
        username="sentinel_admin", password=ADMIN_PW, role="admin"
    )
    (settings.upload_dir / "sentinel.json").write_bytes(b'{"artifact":"sentinel-current"}\n')
    return _table_snapshot(settings.database_path)


def test_restore_refuses_tampered_files_and_changes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_var = tmp_path / "target_var"
    sentinel_snapshot = _create_sentinel_target(target_var)
    _point_cli_env(monkeypatch, target_var)

    # 1. Same-size 1-byte flip in an upload file (checksum mismatch).
    backup_1, _ = _create_sample_backup(tmp_path, "b1")
    upload_copy = backup_1 / BACKUP_UPLOADS_DIRNAME / "sample.json"
    raw = bytearray(upload_copy.read_bytes())
    raw[2] ^= 0x01
    upload_copy.write_bytes(bytes(raw))

    assert cli.main(["restore", str(backup_1), "--force"]) == 1
    assert "checksum" in capsys.readouterr().err.lower()
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot
    assert (target_var / "uploads" / "sentinel.json").exists()
    assert not list(target_var.glob("pre-restore-*"))

    # 2. Size change in an upload file.
    backup_2, _ = _create_sample_backup(tmp_path, "b2")
    (backup_2 / BACKUP_UPLOADS_DIRNAME / "sample.json").write_bytes(b'{"artifact":"longer!!!"}\n')
    assert cli.main(["restore", str(backup_2), "--force"]) == 1
    assert "size mismatch" in capsys.readouterr().err.lower()
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot

    # 3. Corrupted SQLite file whose manifest hash/size was updated -> PRAGMA integrity_check fails.
    backup_3, _ = _create_sample_backup(tmp_path, "b3")
    corrupt_db = backup_3 / BACKUP_DB_FILENAME
    corrupt_db.write_bytes(b"not a valid sqlite database file" * 8)
    manifest_path = backup_3 / BACKUP_MANIFEST_FILENAME
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest_data["files"]:
        if entry["path"] == BACKUP_DB_FILENAME:
            entry["size_bytes"] = corrupt_db.stat().st_size
            entry["sha256"] = sha256_file(corrupt_db)
    manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

    assert cli.main(["restore", str(backup_3), "--force"]) == 1
    assert "integrity" in capsys.readouterr().err.lower()
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot

    # 4. Unlisted extra file smuggled into backup directory.
    backup_4, _ = _create_sample_backup(tmp_path, "b4")
    (backup_4 / BACKUP_UPLOADS_DIRNAME / "extra.json").write_bytes(b"{}\n")
    assert cli.main(["restore", str(backup_4), "--force"]) == 1
    assert "unlisted" in capsys.readouterr().err.lower()
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot
    assert not list(target_var.glob("pre-restore-*"))


def test_restore_refuses_missing_and_malformed_manifests_and_changes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_var = tmp_path / "target_var"
    sentinel_snapshot = _create_sentinel_target(target_var)
    _point_cli_env(monkeypatch, target_var)

    # Missing backup directory.
    assert cli.main(["restore", str(tmp_path / "does-not-exist"), "--force"]) == 1
    assert "not found" in capsys.readouterr().err.lower()

    # Missing manifest.json.
    backup_missing, _ = _create_sample_backup(tmp_path, "missing")
    (backup_missing / BACKUP_MANIFEST_FILENAME).unlink()
    assert cli.main(["restore", str(backup_missing), "--force"]) == 1
    assert "manifest" in capsys.readouterr().err.lower()
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot
    assert not list(target_var.glob("pre-restore-*"))

    # Malformed manifest payloads.
    bad_payloads = [
        "{not json",
        json.dumps({"schema_version": "2", "files": []}),
        json.dumps({"schema_version": "1", "files": []}),
        json.dumps(
            {
                "schema_version": "1",
                "files": [{"path": "../escape.sqlite3", "size_bytes": 1, "sha256": "a" * 64}],
            }
        ),
        json.dumps(
            {
                "schema_version": "1",
                "files": [{"path": "uploads/sample.json", "size_bytes": 1, "sha256": "a" * 64}],
            }
        ),
        json.dumps(
            {
                "schema_version": "1",
                "files": [
                    {"path": BACKUP_DB_FILENAME, "size_bytes": 1, "sha256": "a" * 64},
                    {"path": BACKUP_DB_FILENAME, "size_bytes": 1, "sha256": "a" * 64},
                ],
            }
        ),
    ]
    for idx, payload in enumerate(bad_payloads):
        backup_bad, _ = _create_sample_backup(tmp_path, f"bad{idx}")
        (backup_bad / BACKUP_MANIFEST_FILENAME).write_text(payload, encoding="utf-8")
        assert cli.main(["restore", str(backup_bad), "--force"]) == 1
        assert capsys.readouterr().err.strip()
        assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot


def test_restore_refuses_existing_db_without_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    backup_dir, _ = _create_sample_backup(tmp_path)
    target_var = tmp_path / "target_var"
    sentinel_snapshot = _create_sentinel_target(target_var)

    _point_cli_env(monkeypatch, target_var)
    assert cli.main(["restore", str(backup_dir)]) == 1
    assert "--force" in capsys.readouterr().err
    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == sentinel_snapshot
    assert (target_var / "uploads" / "sentinel.json").exists()
    assert not list(target_var.glob("pre-restore-*"))


def test_restore_with_force_moves_old_data_aside_and_restores_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    backup_dir, source_var = _create_sample_backup(tmp_path)
    expected_snapshot = _table_snapshot(source_var / "evidence-desk.sqlite3")

    target_var = tmp_path / "target_var"
    sentinel_snapshot = _create_sentinel_target(target_var)

    _point_cli_env(monkeypatch, target_var)
    assert cli.main(["restore", str(backup_dir), "--force"]) == 0
    out = capsys.readouterr().out
    assert "pre-restore-" in out
    assert "Next steps:" in out

    pre_restore_dirs = list(target_var.glob("pre-restore-*"))
    assert len(pre_restore_dirs) == 1
    archived = pre_restore_dirs[0]
    assert _table_snapshot(archived / "evidence-desk.sqlite3") == sentinel_snapshot
    assert (archived / "uploads" / "sentinel.json").read_bytes() == (
        b'{"artifact":"sentinel-current"}\n'
    )

    assert _table_snapshot(target_var / "evidence-desk.sqlite3") == expected_snapshot
    assert (target_var / "uploads" / "sample.json").read_bytes() == (
        b'{"artifact":"backup-version"}\n'
    )
    assert not (target_var / "uploads" / "sentinel.json").exists()

    # The backup directory itself must remain intact and verifiable.
    verify_backup(backup_dir)


def test_restore_refuses_backup_inside_target_uploads(tmp_path: Path) -> None:
    target_var = tmp_path / "target_var"
    settings = _settings_for(target_var)
    settings.ensure_directories()
    Database(settings.database_path).initialize()
    backup_dir, _ = _create_sample_backup(tmp_path, "nested_src")
    moved_backup = settings.upload_dir / "nested-backup"
    backup_dir.rename(moved_backup)

    with pytest.raises(Exception, match="upload directory"):
        restore_backup(settings, moved_backup, force=True)


# --- seed-demo ---------------------------------------------------------------


def _row_counts(db_path: Path) -> dict[str, int]:
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        return {
            table: int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608
            for table in ("users", "cases", "manifests", "audit_events")
        }


def test_seed_demo_interactive_is_idempotent_and_never_prints_passwords(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _passwords(monkeypatch, ADMIN_PW, ADMIN_PW, ANALYST_PW, ANALYST_PW, ANALYST2_PW, ANALYST2_PW)

    assert cli.main(["seed-demo"]) == 0
    first_out = capsys.readouterr()
    assert "Created user(s): admin, analyst, analyst2." in first_out.out
    for secret_pw in (ADMIN_PW, ANALYST_PW, ANALYST2_PW):
        assert secret_pw not in first_out.out + first_out.err

    db_path = tmp_path / "var" / "evidence-desk.sqlite3"
    settings = _settings_for(tmp_path / "var")
    database = Database(db_path)
    auth = AuthService(database, settings)
    assert auth.login(username="admin", password=ADMIN_PW, correlation_id="t1") is not None
    analyst_login = auth.login(username="analyst", password=ANALYST_PW, correlation_id="t2")
    assert analyst_login is not None
    assert analyst_login.user.role == "analyst"
    analyst2_login = auth.login(username="analyst2", password=ANALYST2_PW, correlation_id="t3")
    assert analyst2_login is not None
    assert analyst2_login.user.role == "analyst"

    with database.connect() as conn:
        cases = list_cases(conn, analyst_login.user.id)
        titles = {str(row["title"]) for row in cases}
        assert titles == {title for title, _ in DEMO_CASES}
        for row in cases:
            assert int(row["manifest_count"]) == 1
        manifest_audits = conn.execute(
            "SELECT actor_username, result FROM audit_events WHERE action = 'manifest.register'"
        ).fetchall()
        assert len(manifest_audits) == 2
        assert all(
            str(row["actor_username"]) == "cli" and str(row["result"]) == "success"
            for row in manifest_audits
        )

    counts_after_first = _row_counts(db_path)

    # Second run (interactive): must NOT prompt and must NOT change anything.
    def _must_not_prompt(_prompt: str = "") -> str:
        raise AssertionError("seed-demo should not prompt when users already exist")

    monkeypatch.setattr(cli.getpass, "getpass", _must_not_prompt)
    assert cli.main(["seed-demo"]) == 0
    second_out = capsys.readouterr()
    assert "nothing changed" in second_out.out.lower()
    assert _row_counts(db_path) == counts_after_first
    for secret_pw in (ADMIN_PW, ANALYST_PW, ANALYST2_PW):
        assert secret_pw not in second_out.out + second_out.err

    # Third run with --generate-passwords: still changes nothing and prints no passwords.
    assert cli.main(["seed-demo", "--generate-passwords"]) == 0
    third_out = capsys.readouterr()
    assert "nothing changed" in third_out.out.lower()
    assert "Generated passwords" not in third_out.out
    assert _row_counts(db_path) == counts_after_first


def test_seed_demo_generate_passwords_prints_once_and_supports_demo_upload(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["seed-demo", "--generate-passwords"]) == 0
    first_out = capsys.readouterr().out
    assert "Generated passwords" in first_out

    parsed_passwords = dict(
        re.findall(r"^\s+(admin|analyst|analyst2) \((?:admin|analyst)\): (\S+)$", first_out, re.M)
    )
    assert set(parsed_passwords) == {"admin", "analyst", "analyst2"}
    assert len(set(parsed_passwords.values())) == 3
    assert all(len(pw) >= 12 for pw in parsed_passwords.values())

    # Second run prints no passwords and makes no changes.
    assert cli.main(["seed-demo", "--generate-passwords"]) == 0
    second_out = capsys.readouterr()
    assert "nothing changed" in second_out.out.lower()
    for pw in parsed_passwords.values():
        assert pw not in second_out.out + second_out.err

    # Boot the app on the seeded DB: every generated password logs in, and uploading the
    # matching fixture to the seeded normal-01 case succeeds.
    settings = _settings_for(tmp_path / "var")
    app = create_app(settings)
    with TestClient(app) as client:
        assert login(client, "admin", parsed_passwords["admin"]).status_code == 303
        client.post("/logout", data={"csrf_token": csrf_token(client)}, follow_redirects=False)
        assert login(client, "analyst2", parsed_passwords["analyst2"]).status_code == 303
        client.post("/logout", data={"csrf_token": csrf_token(client)}, follow_redirects=False)
        assert login(client, "analyst", parsed_passwords["analyst"]).status_code == 303

        with app.state.database.connect() as conn:
            case_row = conn.execute(
                "SELECT id, case_number FROM cases WHERE title = ?",
                (DEMO_CASES[0][0],),
            ).fetchone()
            assert case_row is not None
            manifests = list_case_manifests(conn, int(case_row["id"]))
            assert len(manifests) == 1
            case_number = str(case_row["case_number"])
            manifest_id = str(manifests[0]["id"])

        artifact_bytes = (FIXTURES_DIR / "normal" / "normal-01-student.json").read_bytes()
        upload_resp = client.post(
            f"/cases/{case_number}/evidence",
            data={"manifest_id": manifest_id, "csrf_token": csrf_token(client)},
            files={"artifact": ("normal-01-student.json", artifact_bytes, "application/json")},
            follow_redirects=False,
        )
        assert upload_resp.status_code == 303


def test_seed_demo_rejects_bad_interactive_passwords_without_partial_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "var" / "evidence-desk.sqlite3"

    # Mismatched confirmation on the second user should leave zero users created.
    _passwords(monkeypatch, ADMIN_PW, ADMIN_PW, ANALYST_PW, "wrong-confirmation")
    assert cli.main(["seed-demo"]) == 1
    assert "do not match" in capsys.readouterr().err
    assert _row_counts(db_path)["users"] == 0

    # Password shorter than 12 characters should leave zero users created.
    _passwords(monkeypatch, "short", "short")
    assert cli.main(["seed-demo"]) == 1
    assert "at least 12 characters" in capsys.readouterr().err
    assert _row_counts(db_path)["users"] == 0


def test_seed_demo_preserves_preexisting_user_and_seeds_missing_items(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings_for(tmp_path / "var")
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()
    AuthService(database, settings).create_user(username="admin", password=ADMIN_PW, role="admin")

    result = seed_demo(database, settings, generate_passwords=True)
    assert result.changed is True
    assert result.created_users == ("analyst", "analyst2")
    assert [username for username, _, _ in result.generated_passwords] == ["analyst", "analyst2"]
    assert all(case.case_created and case.manifest_registered for case in result.cases)

    # Original admin password still works.
    auth = AuthService(database, settings)
    assert auth.login(username="admin", password=ADMIN_PW, correlation_id="keep") is not None

    # Running again via CLI reports nothing changed.
    assert cli.main(["seed-demo", "--generate-passwords"]) == 0
    assert "nothing changed" in capsys.readouterr().out.lower()
