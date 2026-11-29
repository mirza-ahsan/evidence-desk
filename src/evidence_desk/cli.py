"""Command-line management utilities.

No password is accepted as a command-line argument, keeping it out of shell
history and process listings.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from evidence_desk import __version__
from evidence_desk.core.config import DEFAULT_SECRET, SECRET_KEY_ERROR, Settings, get_settings
from evidence_desk.core.envfile import (
    SecretKeyOutcome,
    ensure_secret_key,
    read_secret_key,
    secret_key_in_process_environment,
)
from evidence_desk.core.errors import AppError
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService
from evidence_desk.services.maintenance import create_backup, restore_backup, seed_demo
from evidence_desk.services.manifests import CLI_ACTOR, read_manifest_file, register_manifest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence-desk",
        description="EvidenceDesk management commands. See docs/guides/setup.md.",
    )
    parser.add_argument("--version", action="version", version=f"evidence-desk {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser(
        "init", help="Create .env with a random secret key if it is missing (never overwrites)."
    )
    init.add_argument(
        "--rotate-secret",
        action="store_true",
        help="Replace the secret key. Every session and pending confirmation becomes invalid.",
    )
    subparsers.add_parser("init-db", help="Create runtime directories and apply migrations.")

    create_user = subparsers.add_parser("create-user", help="Create an Admin or Analyst user.")
    create_user.add_argument("--username", help="Username; prompts when omitted.")
    create_user.add_argument(
        "--role",
        choices=("admin", "analyst"),
        default="analyst",
        help="Role to assign (default: analyst).",
    )
    disable_user = subparsers.add_parser(
        "disable-user", help="Disable an account and sign out its sessions."
    )
    disable_user.add_argument("--username", help="Username; prompts when omitted.")
    enable_user = subparsers.add_parser("enable-user", help="Re-enable a disabled account.")
    enable_user.add_argument("--username", help="Username; prompts when omitted.")
    set_password = subparsers.add_parser(
        "set-password", help="Reset a user's password and sign out its sessions."
    )
    set_password.add_argument("--username", help="Username; prompts when omitted.")
    register = subparsers.add_parser(
        "register-manifest", help="Register a trusted case manifest from a local file."
    )
    register.add_argument("--case", required=True, help="Case number shown on the case page.")
    register.add_argument("manifest", type=Path, help="Trusted manifest JSON file.")

    backup = subparsers.add_parser(
        "backup",
        help="Create a timestamped online backup of the database and uploads (excludes .env).",
    )
    backup.add_argument(
        "dest_dir",
        type=Path,
        metavar="DEST_DIR",
        help="Directory in which to create the UTC-timestamped backup.",
    )

    restore = subparsers.add_parser(
        "restore",
        help="Verify and restore a backup into the configured database and upload paths.",
    )
    restore.add_argument(
        "backup_dir",
        type=Path,
        metavar="BACKUP_DIR",
        help="Timestamped backup directory containing manifest.json.",
    )
    restore.add_argument(
        "--force",
        action="store_true",
        help="Move an existing database and uploads aside before restoring.",
    )

    seed = subparsers.add_parser(
        "seed-demo",
        help="Idempotently create demo users, cases and trusted manifests.",
    )
    seed.add_argument(
        "--generate-passwords",
        action="store_true",
        help="Generate random passwords for newly created users and print them once.",
    )
    # Show each command's summary at the top of its own --help as well.
    for action in subparsers._choices_actions:
        subparsers.choices[action.dest].description = action.help
    return parser


ENV_FILE = Path(".env")


def _init(*, rotate: bool) -> int:
    """Create or rotate the secret key in ./.env. The key is never printed."""
    try:
        outcome = ensure_secret_key(ENV_FILE, rotate=rotate)
    except OSError as exc:
        print(f"Could not update {ENV_FILE}: {exc.strerror or exc}", file=sys.stderr)
        return 1

    if outcome is SecretKeyOutcome.CREATED_FILE:
        print(f"Created {ENV_FILE} with a new random secret key (permissions 0600).")
    elif outcome is SecretKeyOutcome.ADDED_KEY:
        print(f"Added a new random secret key to {ENV_FILE}.")
    elif outcome is SecretKeyOutcome.ROTATED:
        print(f"Replaced the secret key in {ENV_FILE}.")
        print(
            "All existing sessions and pending confirmations are now invalid; "
            "every user must sign in again. Restart the app to use the new key."
        )
    else:
        print(f"{ENV_FILE} already has a secret key; it was not changed.")
        if read_secret_key(ENV_FILE) == DEFAULT_SECRET:
            print(
                "Warning: that key is the insecure default and the app will refuse it. "
                "Run `evidence-desk init --rotate-secret` to replace it.",
                file=sys.stderr,
            )

    if secret_key_in_process_environment():
        print(
            "Warning: EVIDENCE_DESK_SECRET_KEY is also set in the environment, "
            f"and that value overrides {ENV_FILE}.",
            file=sys.stderr,
        )
    if outcome is not SecretKeyOutcome.ROTATED:
        print(
            "Next: run `uv run evidence-desk init-db`, then either "
            "`uv run evidence-desk seed-demo --generate-passwords` (demo data) or "
            "`uv run evidence-desk create-user --role admin`."
        )
    return 0


def _backup(settings: Settings, dest_dir: Path) -> int:
    try:
        result = create_backup(settings, dest_dir)
    except AppError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    print(
        f"Backup created at {result.backup_dir} "
        f"({len(result.files)} file(s), including {result.upload_count} upload(s))."
    )
    print(
        "Reminder: .env and EVIDENCE_DESK_SECRET_KEY are never included in backups; "
        "back up the secret key separately."
    )
    return 0


def _restore(settings: Settings, backup_dir: Path, *, force: bool) -> int:
    try:
        result = restore_backup(settings, backup_dir, force=force)
    except AppError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    if result.pre_restore_dir is not None:
        print(f"Moved existing data aside to {result.pre_restore_dir}.")
    print(
        f"Restored database to {result.database_path} and "
        f"{result.restored_uploads} upload file(s) to {result.uploads_dir}."
    )
    print("Next steps:")
    print(
        "  1. Start the app (`make run` or "
        "`uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000`)."
    )
    print("  2. Sign in at http://127.0.0.1:8000/login to verify login.")
    print("  3. Open a case page to verify restored case data.")
    print("  4. Open http://127.0.0.1:8000/admin/audit as an Admin to verify the audit view.")
    return 0


def _prompt_demo_password(username: str, role: str) -> str:
    password = getpass.getpass(f"Password for {username} ({role}): ")
    confirmation = getpass.getpass(f"Confirm password for {username}: ")
    if password != confirmation:
        raise AppError("VALIDATION_FAILED", f"Passwords for '{username}' do not match.")
    return password


def _seed_demo(database: Database, settings: Settings, *, generate_passwords: bool) -> int:
    try:
        result = seed_demo(
            database,
            settings,
            generate_passwords=generate_passwords,
            password_provider=None if generate_passwords else _prompt_demo_password,
        )
    except AppError as exc:
        print(exc.message, file=sys.stderr)
        return 1

    if not result.changed:
        print("Demo data is already seeded; nothing changed.")
        return 0
    if result.created_users:
        print(f"Created user(s): {', '.join(result.created_users)}.")
    if result.generated_passwords:
        print("Generated passwords (shown once; save them now):")
        for username, role, password in result.generated_passwords:
            print(f"  {username} ({role}): {password}")
    for case in result.cases:
        if case.case_created or case.manifest_registered:
            print(
                f"Case {case.case_number} ('{case.title}'): "
                f"manifest {case.manifest_filename} ready."
            )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    # `init` must work before any secret exists, so it runs before settings load.
    if args.command == "init":
        return _init(rotate=args.rotate_secret)

    try:
        settings = get_settings()
    except ValidationError as exc:
        # Print only our own message: a validation error can echo input values.
        secret_problem = SECRET_KEY_ERROR in str(exc)
        if secret_problem:
            print(SECRET_KEY_ERROR, file=sys.stderr)
        else:
            # Name the settings, never echo their values.
            fields = sorted(
                {
                    f"EVIDENCE_DESK_{str(err['loc'][0]).upper()}"
                    for err in exc.errors()
                    if err["loc"]
                }
            )
            print(
                "Invalid configuration. Check: " + (", ".join(fields) or "the .env file") + ".",
                file=sys.stderr,
            )
        return 1

    if args.command == "backup":
        return _backup(settings, args.dest_dir)

    if args.command == "restore":
        return _restore(settings, args.backup_dir, force=args.force)

    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()

    if args.command == "init-db":
        print(f"Database initialized at {settings.database_path}")
        return 0

    if args.command == "create-user":
        username = args.username or input("Username: ").strip()
        password = getpass.getpass("Password: ")
        confirmation = getpass.getpass("Confirm password: ")
        if password != confirmation:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        service = AuthService(database, settings)
        try:
            user = service.create_user(username=username, password=password, role=args.role)
        except AppError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        print(f"Created {user.role} user '{user.username}'.")
        return 0

    if args.command in {"disable-user", "enable-user", "set-password"}:
        username = args.username or input("Username: ").strip()
        service = AuthService(database, settings)
        try:
            target = service.get_user_by_username(username)
            if args.command == "set-password":
                password = getpass.getpass("New password: ")
                confirmation = getpass.getpass("Confirm new password: ")
                if password != confirmation:
                    print("Passwords do not match.", file=sys.stderr)
                    return 1
                service.reset_password(user_id=target.id, new_password=password)
                print(f"Password reset for '{target.username}'. Their sessions were signed out.")
            else:
                active = args.command == "enable-user"
                service.set_user_active(user_id=target.id, active=active)
                if active:
                    print(f"Enabled user '{target.username}'.")
                else:
                    print(
                        f"Disabled user '{target.username}'. "
                        "Their sessions were signed out."
                    )
        except AppError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        return 0

    if args.command == "register-manifest":
        try:
            payload = read_manifest_file(args.manifest)
            created = register_manifest(database, args.case, payload, CLI_ACTOR)
        except AppError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        print("Manifest registered." if created else "Manifest already registered.")
        return 0

    if args.command == "seed-demo":
        return _seed_demo(database, settings, generate_passwords=args.generate_passwords)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
