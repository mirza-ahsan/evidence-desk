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

from evidence_desk.core.config import DEFAULT_SECRET, SECRET_KEY_ERROR, get_settings
from evidence_desk.core.envfile import (
    SecretKeyOutcome,
    ensure_secret_key,
    read_secret_key,
    secret_key_in_process_environment,
)
from evidence_desk.core.errors import AppError
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService
from evidence_desk.services.manifests import CLI_ACTOR, read_manifest_file, register_manifest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evidence-desk")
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
    register = subparsers.add_parser(
        "register-manifest", help="Register a trusted case manifest from a local file."
    )
    register.add_argument("--case", required=True, help="Case number shown on the case page.")
    register.add_argument("manifest", type=Path, help="Trusted manifest JSON file.")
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
        print("Next: run `evidence-desk init-db`, then `evidence-desk create-user --role admin`.")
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
        print(SECRET_KEY_ERROR if secret_problem else "Invalid configuration.", file=sys.stderr)
        return 1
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

    if args.command == "register-manifest":
        try:
            payload = read_manifest_file(args.manifest)
            created = register_manifest(database, args.case, payload, CLI_ACTOR)
        except AppError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        print("Manifest registered." if created else "Manifest already registered.")
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
