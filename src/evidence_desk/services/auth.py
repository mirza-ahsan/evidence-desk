"""Authentication, session lifecycle, and user creation."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import timedelta

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.core.security import (
    generate_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    verify_password,
)
from evidence_desk.core.time import to_utc_iso, utc_now
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.sessions import SessionRepository
from evidence_desk.repositories.users import UserRecord, UserRepository

VALID_ROLES = frozenset({"admin", "analyst"})
# Bound user-controlled request paths before they are written to the audit log.
MAX_AUDITED_PATH_LENGTH = 256

# TH-06: an unknown or inactive username is checked against this hash, so every
# login attempt runs exactly one Argon2 verification and takes about as long.
# It is made once, by the same PasswordHasher as real hashes, from a random
# password that is never stored or reused.
_DUMMY_PASSWORD_HASH = hash_password(generate_token())


@dataclass(frozen=True, slots=True)
class AuthUser:
    id: int
    username: str
    role: str


@dataclass(frozen=True, slots=True)
class LoginResult:
    token: str
    user: AuthUser
    expires_at: str


class AuthService:
    """Coordinates user lookup, password checks, sessions, and audit entries."""

    def __init__(
        self,
        database: Database,
        settings: Settings,
        users: UserRepository | None = None,
        sessions: SessionRepository | None = None,
        audit: AuditRepository | None = None,
    ) -> None:
        self._database = database
        self._settings = settings
        self._users = users or UserRepository()
        self._sessions = sessions or SessionRepository()
        self._audit = audit or AuditRepository()

    def login(
        self,
        *,
        username: str,
        password: str,
        correlation_id: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> LoginResult | None:
        normalized_username = username.strip()
        with self._database.transaction() as connection:
            user = self._users.get_by_username(connection, normalized_username)
            if user is not None and user.is_active:
                password_valid = verify_password(password, user.password_hash)
            else:
                verify_password(password, _DUMMY_PASSWORD_HASH)
                password_valid = False
            if user is None or not password_valid:
                self._audit.append(
                    connection,
                    action="auth.login",
                    target="session",
                    result="failure",
                    reason="invalid_credentials",
                    actor_username=normalized_username or None,
                    correlation_id=correlation_id,
                )
                return None

            if password_needs_rehash(user.password_hash):
                # Upgrade the stored hash to the current Argon2 parameters while
                # the plaintext is available (it is never stored or logged).
                self._users.update_password_hash(connection, user.id, hash_password(password))

            token = generate_token()
            expires_at = to_utc_iso(
                utc_now() + timedelta(seconds=self._settings.session_ttl_seconds)
            )
            self._sessions.create(
                connection,
                user_id=user.id,
                token_hash=self._token_hash(token),
                expires_at=expires_at,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            self._audit.append(
                connection,
                action="auth.login",
                target="session",
                result="success",
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
            )
            return LoginResult(
                token=token,
                user=self._to_auth_user(user),
                expires_at=expires_at,
            )

    def resolve_session(self, token: str | None) -> AuthUser | None:
        if not token:
            return None
        with self._database.connect() as connection:
            session = self._sessions.get_active_by_token_hash(connection, self._token_hash(token))
            if session is None:
                return None
            user = self._users.get_by_id(connection, session.user_id)
            if user is None or not user.is_active:
                return None
            return self._to_auth_user(user)

    def logout(self, *, token: str | None, user: AuthUser, correlation_id: str) -> None:
        if not token:
            return
        with self._database.transaction() as connection:
            self._sessions.revoke(connection, self._token_hash(token))
            self._audit.append(
                connection,
                action="auth.logout",
                target="session",
                result="success",
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
            )

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: str,
        actor: AuthUser | None = None,
        correlation_id: str | None = None,
    ) -> AuthUser:
        normalized_username = self._validate_username(username)
        if role not in VALID_ROLES:
            raise AppError("VALIDATION_FAILED", "Role must be 'admin' or 'analyst'.")
        self._validate_password(password)

        with self._database.transaction() as connection:
            if self._users.get_by_username(connection, normalized_username) is not None:
                raise AppError(
                    "CONFLICT",
                    "A user with that username already exists.",
                    status_code=409,
                )
            user = self._users.create(
                connection,
                username=normalized_username,
                password_hash=hash_password(password),
                role=role,
            )
            self._audit.append(
                connection,
                action="user.create",
                target=f"user:{user.id}",
                result="success",
                # The management CLI is not a signed-in user: no role, and no
                # error-code reason (application.md §4).
                actor_user_id=actor.id if actor else None,
                actor_username=actor.username if actor else "cli",
                role=actor.role if actor else None,
                correlation_id=correlation_id,
                metadata={"created_role": user.role},
            )
            return self._to_auth_user(user)

    def list_users(self) -> list[UserRecord]:
        with self._database.connect() as connection:
            return self._users.list_all(connection)

    def get_user_by_username(self, username: str) -> UserRecord:
        with self._database.connect() as connection:
            user = self._users.get_by_username(connection, username.strip())
        if user is None:
            raise AppError("NOT_FOUND", "User not found.", status_code=404)
        return user

    def set_user_active(
        self,
        *,
        user_id: int,
        active: bool,
        actor: AuthUser | None = None,
        correlation_id: str | None = None,
    ) -> UserRecord:
        if actor is not None and actor.id == user_id and not active:
            raise AppError("VALIDATION_FAILED", "You cannot disable your own account.")
        with self._database.transaction() as connection:
            user = self._require_user(connection, user_id)
            self._users.set_active(connection, user.id, active=active)
            if not active:
                # A disabled account must not keep working through a live session.
                self._sessions.revoke_all_for_user(connection, user.id)
            self._audit.append(
                connection,
                action="user.enable" if active else "user.disable",
                target=f"user:{user.id}",
                result="success",
                actor_user_id=actor.id if actor else None,
                actor_username=actor.username if actor else "cli",
                role=actor.role if actor else None,
                correlation_id=correlation_id,
            )
            return user

    def reset_password(
        self,
        *,
        user_id: int,
        new_password: str,
        actor: AuthUser | None = None,
        correlation_id: str | None = None,
    ) -> UserRecord:
        self._validate_password(new_password)
        with self._database.transaction() as connection:
            user = self._require_user(connection, user_id)
            self._users.update_password_hash(connection, user.id, hash_password(new_password))
            self._sessions.revoke_all_for_user(connection, user.id)
            self._audit.append(
                connection,
                action="user.password_reset",
                target=f"user:{user.id}",
                result="success",
                actor_user_id=actor.id if actor else None,
                actor_username=actor.username if actor else "cli",
                role=actor.role if actor else None,
                correlation_id=correlation_id,
            )
            return user

    def change_password(
        self,
        *,
        user: AuthUser,
        current_password: str,
        new_password: str,
        correlation_id: str | None = None,
    ) -> None:
        """Change the signed-in user's own password and sign out every session."""
        self._validate_password(new_password)
        valid = False
        with self._database.transaction() as connection:
            record = self._require_user(connection, user.id)
            valid = verify_password(current_password, record.password_hash)
            if valid:
                self._users.update_password_hash(connection, record.id, hash_password(new_password))
                self._sessions.revoke_all_for_user(connection, record.id)
            self._audit.append(
                connection,
                action="user.password_change",
                target=f"user:{record.id}",
                result="success" if valid else "failure",
                reason=None if valid else "VALIDATION_FAILED",
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
            )
        if not valid:
            raise AppError("VALIDATION_FAILED", "Current password is not correct.")

    def change_username(
        self, *, user: AuthUser, username: str, current_password: str, correlation_id: str
    ) -> None:
        username = self._validate_username(username)
        with self._database.transaction() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._require_user(connection, user.id)
            if not record.is_active or not verify_password(current_password, record.password_hash):
                raise AppError("VALIDATION_FAILED", "Current password is not correct.")
            existing = self._users.get_by_username(connection, username)
            if existing is not None and existing.id != record.id:
                raise AppError("CONFLICT", "That username is already in use.", status_code=409)
            if username == record.username:
                return
            self._users.update_username(connection, record.id, username)
            self._audit.append(
                connection,
                action="user.username_change",
                result="success",
                target=f"user:{record.id}",
                actor_user_id=record.id,
                actor_username=record.username,
                role=record.role,
                correlation_id=correlation_id,
                metadata={"new_username": username},
            )

    def promote_user(self, *, user_id: int, actor: AuthUser, correlation_id: str) -> None:
        with self._database.transaction() as connection:
            connection.execute("BEGIN IMMEDIATE")
            admin = self._require_user(connection, actor.id)
            if not admin.is_active or admin.role != "admin":
                raise AppError("FORBIDDEN", "Administrator access required.", status_code=403)
            user = self._require_user(connection, user_id)
            if not user.is_active or user.role != "analyst":
                raise AppError("VALIDATION_FAILED", "Only active analysts can be promoted.")
            self._users.promote(connection, user.id)
            self._sessions.revoke_all_for_user(connection, user.id)
            self._audit.append(
                connection,
                action="user.promote",
                result="success",
                target=f"user:{user.id}",
                actor_user_id=admin.id,
                actor_username=admin.username,
                role=admin.role,
                correlation_id=correlation_id,
                metadata={"previous_role": user.role, "new_role": "admin"},
            )

    def record_access_denied(
        self,
        *,
        user: AuthUser,
        method: str,
        path: str,
        required_role: str,
        reason: str,
        correlation_id: str,
        target: str | None = None,
    ) -> None:
        """Audit an authorization or object-ownership denial (D-25).

        ``path`` must be the URL path only, never the query string.
        """
        bounded_path = path[:MAX_AUDITED_PATH_LENGTH]
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="access.denied",
                target=(target or bounded_path)[:MAX_AUDITED_PATH_LENGTH],
                result="denied",
                reason=reason,
                actor_user_id=user.id,
                actor_username=user.username,
                role=user.role,
                correlation_id=correlation_id,
                metadata={"method": method, "path": bounded_path, "required_role": required_role},
            )

    def record_csrf_rejected(
        self,
        *,
        user: AuthUser | None,
        method: str,
        path: str,
        correlation_id: str,
    ) -> None:
        """Audit a request refused by the CSRF check (contracts/application.md §4).

        The actor columns are filled only when ``user`` comes from a valid
        session. ``path`` must be the URL path only; token values are never
        recorded.
        """
        bounded_path = path[:MAX_AUDITED_PATH_LENGTH]
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="csrf.rejected",
                target=bounded_path,
                result="denied",
                reason="CSRF_FAILED",
                actor_user_id=user.id if user else None,
                actor_username=user.username if user else None,
                role=user.role if user else None,
                correlation_id=correlation_id,
                metadata={"method": method, "path": bounded_path},
            )

    def record_rate_limited(
        self, *, username: str, scope: str, target: str | None, correlation_id: str
    ) -> None:
        """Audit a request blocked by a rate limit (D-26). Never records the password."""
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="auth.rate_limited",
                target=target,
                result="denied",
                reason="RATE_LIMITED",
                actor_username=username.strip() or None,
                correlation_id=correlation_id,
                metadata={"scope": scope},
            )

    def purge_expired_sessions(self) -> int:
        """Delete expired and revoked sessions; called at startup. Returns the count."""
        with self._database.transaction() as connection:
            return self._sessions.delete_expired(connection)

    def _token_hash(self, token: str) -> str:
        return hash_token(token, self._settings.secret_key.get_secret_value())

    @staticmethod
    def _validate_username(username: str) -> str:
        normalized = username.strip()
        if not normalized or len(normalized) > 64:
            raise AppError("VALIDATION_FAILED", "Username must be between 1 and 64 characters.")
        if not normalized.isprintable():
            raise AppError("VALIDATION_FAILED", "Username must use printable characters.")
        return normalized

    @staticmethod
    def _validate_password(password: str) -> None:
        if len(password) < 12:
            raise AppError("VALIDATION_FAILED", "Password must be at least 12 characters.")
        if len(password) > 1024:
            raise AppError("VALIDATION_FAILED", "Password must be at most 1024 characters.")

    def _require_user(self, connection: sqlite3.Connection, user_id: int) -> UserRecord:
        user = self._users.get_by_id(connection, user_id)
        if user is None:
            raise AppError("NOT_FOUND", "User not found.", status_code=404)
        return user

    @staticmethod
    def _to_auth_user(user: UserRecord) -> AuthUser:
        return AuthUser(id=user.id, username=user.username, role=user.role)
