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

from evidence_desk.core.config import get_settings
from evidence_desk.core.errors import AppError
from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthService
from evidence_desk.services.manifests import register_manifest


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evidence-desk")
    subparsers = parser.add_subparsers(dest="command", required=True)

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


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()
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
            created = register_manifest(database, args.case, args.manifest)
        except AppError as exc:
            print(exc.message, file=sys.stderr)
            return 1
        print("Manifest registered." if created else "Manifest already registered.")
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
