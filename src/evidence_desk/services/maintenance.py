"""Backup, restore and idempotent demo seeding for the management CLI (S13, D-29).

All business logic for ``evidence-desk backup``, ``evidence-desk restore`` and
``evidence-desk seed-demo`` lives here so ``cli.py`` stays a thin argument
parser.

Security invariants:
- Backups use the SQLite online backup API (safe while the app runs in WAL
  mode), copy verified uploads excluding ``.tmp/``, and never copy ``.env`` or
  the secret key.
- Restores verify every file in ``manifest.json`` (presence, size, SHA-256 and
  absence of unexpected files) and run ``PRAGMA integrity_check`` on the backup
  database before modifying anything on disk.
- Demo seeding never hard-codes passwords and is idempotent: re-running it
  changes nothing and prompts for or prints no passwords.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.core.security import constant_time_equal
from evidence_desk.core.time import to_utc_iso, utc_now
from evidence_desk.db.database import Database
from evidence_desk.engine.hashing import sha256_file
from evidence_desk.repositories.cases import list_cases
from evidence_desk.repositories.users import UserRepository
from evidence_desk.services.auth import AuthService, AuthUser
from evidence_desk.services.cases import ANALYST_ROLE, create_case
from evidence_desk.services.intake import TMP_DIRNAME
from evidence_desk.services.manifests import CLI_ACTOR, read_manifest_file, register_manifest

BACKUP_SCHEMA_VERSION: Final = "1"
BACKUP_DB_FILENAME: Final = "evidence-desk.sqlite3"
BACKUP_UPLOADS_DIRNAME: Final = "uploads"
BACKUP_MANIFEST_FILENAME: Final = "manifest.json"
PRE_RESTORE_PREFIX: Final = "pre-restore-"
MIN_SQLITE_HEADER_BYTES: Final = 100
GENERATED_PASSWORD_BYTES: Final = 18

EXCLUDED_UPLOAD_DIRS: Final = frozenset({TMP_DIRNAME})
EXCLUDED_FILENAMES: Final = frozenset({".env"})

REPO_ROOT: Final = Path(__file__).resolve().parents[3]
DEFAULT_MANIFESTS_DIR: Final = Path("tests/fixtures/manifests")

DEMO_USERS: Final[tuple[tuple[str, str], ...]] = (
    ("admin", "admin"),
    ("analyst", "analyst"),
    ("analyst2", "analyst"),
)
DEMO_CASES: Final[tuple[tuple[str, str], ...]] = (
    ("Normal profile \u2014 student research", "normal-01-student.manifest.json"),
    ("Adverse profile \u2014 threshold boundary", "adverse-04-threshold-boundary.manifest.json"),
)

_SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")

Clock = Callable[[], datetime]
PasswordProvider = Callable[[str, str], str]


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    path: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class BackupResult:
    backup_dir: Path
    database_path: Path
    uploads_dir: Path
    manifest_path: Path
    files: tuple[ManifestEntry, ...]
    upload_count: int


@dataclass(frozen=True, slots=True)
class RestoreResult:
    backup_dir: Path
    database_path: Path
    uploads_dir: Path
    restored_uploads: int
    pre_restore_dir: Path | None


@dataclass(frozen=True, slots=True)
class SeededCase:
    case_number: str
    title: str
    manifest_filename: str
    case_created: bool
    manifest_registered: bool


@dataclass(frozen=True, slots=True)
class SeedDemoResult:
    created_users: tuple[str, ...]
    generated_passwords: tuple[tuple[str, str, str], ...]
    cases: tuple[SeededCase, ...]

    @property
    def changed(self) -> bool:
        return bool(
            self.created_users
            or any(case.case_created or case.manifest_registered for case in self.cases)
        )


def _utc_stamp(now: datetime) -> str:
    """Return a sortable, cross-platform (colon-free) UTC timestamp."""
    return now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _create_unique_dir(parent: Path, base_name: str) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    candidate = parent / base_name
    suffix = 0
    while True:
        try:
            candidate.mkdir(exist_ok=False)
            return candidate
        except FileExistsError:
            suffix += 1
            candidate = parent / f"{base_name}-{suffix}"


def _is_excluded_filename(name: str) -> bool:
    return name in EXCLUDED_FILENAMES or name.startswith(".env.")


def _manifest_entry(path: Path, rel_posix: str) -> ManifestEntry:
    return ManifestEntry(
        path=rel_posix,
        size_bytes=path.stat().st_size,
        sha256=sha256_file(path),
    )


def _is_within(child: Path, parent: Path) -> bool:
    resolved_child = child.resolve()
    resolved_parent = parent.resolve()
    return resolved_child == resolved_parent or resolved_parent in resolved_child.parents


def create_backup(
    settings: Settings,
    dest_dir: Path,
    *,
    clock: Clock = utc_now,
) -> BackupResult:
    """Create a timestamped backup of the SQLite database and uploads directory.

    The backup never copies ``.env`` (or the secret key) and excludes the
    upload ``.tmp/`` staging directory and symlinks.
    """
    source_db = settings.database_path
    if not source_db.is_file():
        raise AppError(
            "BACKUP_FAILED",
            f"Database file not found at {source_db}; nothing to back up.",
        )
    if dest_dir.exists() and not dest_dir.is_dir():
        raise AppError("BACKUP_FAILED", f"Backup destination is not a directory: {dest_dir}")
    if settings.upload_dir.exists() and _is_within(dest_dir, settings.upload_dir):
        raise AppError(
            "BACKUP_FAILED",
            "Backup destination must not be inside the upload directory.",
        )

    now = clock()
    try:
        backup_dir = _create_unique_dir(dest_dir, _utc_stamp(now))
    except OSError as exc:
        raise AppError(
            "BACKUP_FAILED", f"Could not create backup directory: {exc.strerror or exc}"
        ) from exc

    try:
        dest_db = backup_dir / BACKUP_DB_FILENAME
        _backup_sqlite(source_db, dest_db)

        dest_uploads = backup_dir / BACKUP_UPLOADS_DIRNAME
        dest_uploads.mkdir(parents=True, exist_ok=True)
        upload_entries = _copy_uploads(settings.upload_dir, dest_uploads)

        entries = tuple(
            sorted(
                [_manifest_entry(dest_db, BACKUP_DB_FILENAME), *upload_entries],
                key=lambda item: item.path,
            )
        )
        manifest_path = backup_dir / BACKUP_MANIFEST_FILENAME
        manifest_payload = {
            "schema_version": BACKUP_SCHEMA_VERSION,
            "created_at": to_utc_iso(now),
            "database": BACKUP_DB_FILENAME,
            "uploads_dir": BACKUP_UPLOADS_DIRNAME,
            "files": [
                {
                    "path": entry.path,
                    "size_bytes": entry.size_bytes,
                    "sha256": entry.sha256,
                }
                for entry in entries
            ],
        }
        manifest_path.write_text(
            json.dumps(manifest_payload, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
    except Exception:
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise

    return BackupResult(
        backup_dir=backup_dir,
        database_path=dest_db,
        uploads_dir=dest_uploads,
        manifest_path=manifest_path,
        files=entries,
        upload_count=len(upload_entries),
    )


def _backup_sqlite(source_db: Path, dest_db: Path) -> None:
    """Copy ``source_db`` with the SQLite online backup API."""
    try:
        with (
            contextlib.closing(sqlite3.connect(source_db, timeout=5.0)) as source_conn,
            contextlib.closing(sqlite3.connect(dest_db)) as dest_conn,
        ):
            source_conn.backup(dest_conn)
            # Switch the snapshot out of WAL mode so it is a self-contained
            # single file that never spawns -wal/-shm sidecars when inspected.
            dest_conn.execute("PRAGMA journal_mode = DELETE")
    except sqlite3.Error as exc:
        raise AppError("BACKUP_FAILED", f"Database backup failed: {exc}") from exc


def _copy_uploads(source_uploads: Path, dest_uploads: Path) -> list[ManifestEntry]:
    if not source_uploads.is_dir():
        return []
    entries: list[ManifestEntry] = []
    for root_str, dirnames, filenames in os.walk(source_uploads, followlinks=False):
        root = Path(root_str)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in EXCLUDED_UPLOAD_DIRS and not (root / name).is_symlink()
        )
        rel_root = root.relative_to(source_uploads)
        for name in sorted(filenames):
            if _is_excluded_filename(name):
                continue
            src_file = root / name
            if src_file.is_symlink() or not src_file.is_file():
                continue
            rel_file = (rel_root / name) if rel_root != Path(".") else Path(name)
            dst_file = dest_uploads / rel_file
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
            manifest_rel = (Path(BACKUP_UPLOADS_DIRNAME) / rel_file).as_posix()
            entries.append(_manifest_entry(dst_file, manifest_rel))
    return entries


def _is_safe_manifest_path(raw: str) -> bool:
    if not raw or "\\" in raw or raw.startswith("/"):
        return False
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return False
    if any(part in EXCLUDED_UPLOAD_DIRS for part in parts):
        return False
    if _is_excluded_filename(parts[-1]):
        return False
    return raw == BACKUP_DB_FILENAME or (len(parts) >= 2 and parts[0] == BACKUP_UPLOADS_DIRNAME)


def _parse_backup_manifest(manifest_path: Path) -> list[ManifestEntry]:
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise AppError("BACKUP_INVALID", f"Backup manifest is missing: {manifest_path}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise AppError("BACKUP_INVALID", "Backup manifest.json could not be parsed.") from exc

    if not isinstance(data, dict) or data.get("schema_version") != BACKUP_SCHEMA_VERSION:
        raise AppError("BACKUP_INVALID", "Backup manifest.json has an unsupported schema.")
    raw_files = data.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise AppError("BACKUP_INVALID", "Backup manifest.json lists no files.")

    entries: list[ManifestEntry] = []
    seen_paths: set[str] = set()
    for item in raw_files:
        if not isinstance(item, dict):
            raise AppError("BACKUP_INVALID", "Backup manifest.json contains an invalid entry.")
        path = item.get("path")
        size_bytes = item.get("size_bytes")
        digest = item.get("sha256")
        if (
            not isinstance(path, str)
            or not _is_safe_manifest_path(path)
            or not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes < 0
            or not isinstance(digest, str)
            or _SHA256_PATTERN.fullmatch(digest) is None
        ):
            raise AppError("BACKUP_INVALID", "Backup manifest.json contains invalid file fields.")
        if path in seen_paths:
            raise AppError("BACKUP_INVALID", f"Duplicate manifest entry: {path}")
        seen_paths.add(path)
        entries.append(ManifestEntry(path=path, size_bytes=size_bytes, sha256=digest))

    if BACKUP_DB_FILENAME not in seen_paths:
        raise AppError(
            "BACKUP_INVALID",
            f"Backup manifest.json is missing {BACKUP_DB_FILENAME}.",
        )
    return entries


def _check_sqlite_integrity(db_path: Path) -> None:
    if db_path.stat().st_size < MIN_SQLITE_HEADER_BYTES:
        raise AppError("BACKUP_CORRUPT", "Backup database is empty or truncated.")
    uri = f"{db_path.resolve().as_uri()}?mode=ro&immutable=1"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as connection:
            rows = connection.execute("PRAGMA integrity_check").fetchall()
    except sqlite3.Error as exc:
        raise AppError(
            "BACKUP_CORRUPT",
            f"Backup database integrity check failed: {exc}",
        ) from exc
    if rows != [("ok",)]:
        raise AppError("BACKUP_CORRUPT", "Backup database failed PRAGMA integrity_check.")


def verify_backup(backup_dir: Path) -> list[ManifestEntry]:
    """Verify every file in ``backup_dir`` against ``manifest.json`` and run integrity_check."""
    if not backup_dir.is_dir():
        raise AppError("BACKUP_INVALID", f"Backup directory not found: {backup_dir}")

    manifest_path = backup_dir / BACKUP_MANIFEST_FILENAME
    entries = _parse_backup_manifest(manifest_path)

    resolved_root = backup_dir.resolve()
    manifest_paths: set[str] = set()
    for entry in entries:
        manifest_paths.add(entry.path)
        target = backup_dir / Path(*entry.path.split("/"))
        if target.is_symlink() or not target.is_file():
            raise AppError("BACKUP_CORRUPT", f"Backup file is missing: {entry.path}")
        if resolved_root not in target.resolve().parents:
            raise AppError("BACKUP_INVALID", f"Backup path escapes backup directory: {entry.path}")
        if target.stat().st_size != entry.size_bytes:
            raise AppError("BACKUP_CORRUPT", f"Backup file size mismatch: {entry.path}")
        if not constant_time_equal(sha256_file(target), entry.sha256):
            raise AppError("BACKUP_CORRUPT", f"Backup file checksum mismatch: {entry.path}")

    for root_str, dirnames, filenames in os.walk(backup_dir, followlinks=False):
        root = Path(root_str)
        for dirname in dirnames:
            if (root / dirname).is_symlink():
                raise AppError(
                    "BACKUP_INVALID", f"Backup contains an unexpected symlink: {dirname}"
                )
        for filename in filenames:
            path = root / filename
            if path.is_symlink():
                raise AppError(
                    "BACKUP_INVALID", f"Backup contains an unexpected symlink: {filename}"
                )
            rel_posix = path.relative_to(backup_dir).as_posix()
            if rel_posix == BACKUP_MANIFEST_FILENAME:
                continue
            if rel_posix not in manifest_paths:
                raise AppError(
                    "BACKUP_CORRUPT",
                    f"Backup contains an unlisted file: {rel_posix}",
                )

    _check_sqlite_integrity(backup_dir / BACKUP_DB_FILENAME)
    return entries


def _db_sidecars(db_path: Path) -> tuple[Path, Path, Path]:
    return (
        db_path,
        db_path.with_name(f"{db_path.name}-wal"),
        db_path.with_name(f"{db_path.name}-shm"),
    )


def restore_backup(
    settings: Settings,
    backup_dir: Path,
    *,
    force: bool = False,
    clock: Clock = utc_now,
) -> RestoreResult:
    """Verify and restore a backup into the configured database and upload paths.

    Nothing is changed if verification fails or if the target database already
    exists without ``force=True``. With ``force=True``, existing database files
    and uploads are moved aside into ``<db_parent>/pre-restore-<timestamp>/``
    before restoring.
    """
    entries = verify_backup(backup_dir)

    target_db = settings.database_path
    target_uploads = settings.upload_dir
    if target_db.exists() and not force:
        raise AppError(
            "TARGET_EXISTS",
            f"Target database already exists at {target_db}. "
            "Re-run with --force to move current data aside before restoring.",
            status_code=409,
        )
    if target_uploads.exists() and _is_within(backup_dir, target_uploads):
        raise AppError(
            "BACKUP_INVALID",
            "Backup directory must not be inside the target upload directory.",
        )

    pre_restore_dir: Path | None = None
    db_files = _db_sidecars(target_db)
    has_existing_db = any(path.exists() for path in db_files)
    can_move_uploads = (
        target_uploads.exists() and target_uploads.resolve() != target_db.parent.resolve()
    )
    if force and (has_existing_db or can_move_uploads):
        pre_restore_dir = _create_unique_dir(
            target_db.parent, f"{PRE_RESTORE_PREFIX}{_utc_stamp(clock())}"
        )
        for existing_db_file in db_files:
            if existing_db_file.exists():
                shutil.move(str(existing_db_file), str(pre_restore_dir / existing_db_file.name))
        if can_move_uploads:
            shutil.move(str(target_uploads), str(pre_restore_dir / target_uploads.name))

    target_db.parent.mkdir(parents=True, exist_ok=True)
    target_uploads.mkdir(parents=True, exist_ok=True)

    temp_db = target_db.with_name(f".{target_db.name}.{secrets.token_hex(4)}.tmp")
    try:
        shutil.copyfile(backup_dir / BACKUP_DB_FILENAME, temp_db)
        os.replace(temp_db, target_db)
    finally:
        temp_db.unlink(missing_ok=True)

    upload_prefix = f"{BACKUP_UPLOADS_DIRNAME}/"
    restored_uploads = 0
    for entry in entries:
        if not entry.path.startswith(upload_prefix):
            continue
        rel_parts = entry.path.removeprefix(upload_prefix).split("/")
        src_file = backup_dir / BACKUP_UPLOADS_DIRNAME / Path(*rel_parts)
        dst_file = target_uploads / Path(*rel_parts)
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_file, dst_file)
        restored_uploads += 1

    return RestoreResult(
        backup_dir=backup_dir,
        database_path=target_db,
        uploads_dir=target_uploads,
        restored_uploads=restored_uploads,
        pre_restore_dir=pre_restore_dir,
    )


def resolve_manifests_dir(manifests_dir: Path | None = None) -> Path:
    """Locate ``tests/fixtures/manifests`` from explicit path, CWD or repo root."""
    if manifests_dir is not None:
        if manifests_dir.is_dir():
            return manifests_dir
        raise AppError("MANIFEST_UNREADABLE", f"Manifest directory not found: {manifests_dir}")
    if DEFAULT_MANIFESTS_DIR.is_dir():
        return DEFAULT_MANIFESTS_DIR
    repo_manifests = REPO_ROOT / DEFAULT_MANIFESTS_DIR
    if repo_manifests.is_dir():
        return repo_manifests
    raise AppError(
        "MANIFEST_UNREADABLE",
        "Could not locate tests/fixtures/manifests directory.",
    )


def seed_demo(
    database: Database,
    settings: Settings,
    *,
    generate_passwords: bool = False,
    password_provider: PasswordProvider | None = None,
    manifests_dir: Path | None = None,
) -> SeedDemoResult:
    """Idempotently create demo users, demo cases and their trusted manifests.

    Passwords are never hard-coded: each missing user gets either a freshly
    generated random password (when ``generate_passwords=True``) or one
    supplied by ``password_provider``. Existing users are left untouched.
    """
    resolved_manifests = resolve_manifests_dir(manifests_dir)
    manifest_payloads = {
        manifest_file: read_manifest_file(resolved_manifests / manifest_file)
        for _, manifest_file in DEMO_CASES
    }

    user_repo = UserRepository()
    existing_users: dict[str, AuthUser] = {}
    missing_users: list[tuple[str, str]] = []
    with database.connect() as connection:
        for username, role in DEMO_USERS:
            record = user_repo.get_by_username(connection, username)
            if record is not None:
                existing_users[username] = AuthUser(
                    id=record.id,
                    username=record.username,
                    role=record.role,
                )
            else:
                missing_users.append((username, role))

    existing_analyst = existing_users.get("analyst")
    if existing_analyst is not None and existing_analyst.role != ANALYST_ROLE:
        raise AppError(
            "CONFLICT",
            "Existing user 'analyst' does not have the 'analyst' role.",
            status_code=409,
        )

    pending_users: list[tuple[str, str, str]] = []
    generated_passwords: list[tuple[str, str, str]] = []
    for username, role in missing_users:
        if generate_passwords:
            password = secrets.token_urlsafe(GENERATED_PASSWORD_BYTES)
            generated_passwords.append((username, role, password))
        else:
            if password_provider is None:
                raise AppError(
                    "VALIDATION_FAILED",
                    "A password prompt or --generate-passwords is required to create demo users.",
                )
            password = password_provider(username, role)
            if len(password) < 12:
                raise AppError("VALIDATION_FAILED", "Password must be at least 12 characters.")
        pending_users.append((username, role, password))

    auth_service = AuthService(database, settings)
    created_users: list[str] = []
    for username, role, password in pending_users:
        created = auth_service.create_user(username=username, password=password, role=role)
        existing_users[username] = created
        created_users.append(created.username)

    analyst = existing_users["analyst"]
    with database.connect() as connection:
        analyst_cases = list_cases(connection, analyst.id)
    case_by_title: dict[str, str] = {}
    for row in reversed(analyst_cases):
        case_by_title.setdefault(str(row["title"]), str(row["case_number"]))

    seeded_cases: list[SeededCase] = []
    for title, manifest_file in DEMO_CASES:
        case_number = case_by_title.get(title)
        case_created = False
        if case_number is None:
            case_number = create_case(database, analyst, title, request_id="cli-seed-demo")
            case_by_title[title] = case_number
            case_created = True
        manifest_registered = register_manifest(
            database,
            case_number,
            manifest_payloads[manifest_file],
            CLI_ACTOR,
        )
        seeded_cases.append(
            SeededCase(
                case_number=case_number,
                title=title,
                manifest_filename=manifest_file,
                case_created=case_created,
                manifest_registered=manifest_registered,
            )
        )

    return SeedDemoResult(
        created_users=tuple(created_users),
        generated_passwords=tuple(generated_passwords),
        cases=tuple(seeded_cases),
    )
