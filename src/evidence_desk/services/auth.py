"""Authentication, session lifecycle, and user creation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from evidence_desk.core.config import Settings
from evidence_desk.core.errors import AppError
from evidence_desk.core.security import (
    generate_token,
    hash_password,
    hash_token,
    verify_password,
)
from evidence_desk.core.time import to_utc_iso, utc_now
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.sessions import SessionRepository
from evidence_desk.repositories.users import UserRecord, UserRepository

VALID_ROLES = frozenset({"admin", "analyst"})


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
            password_valid = user is not None and verify_password(password, user.password_hash)
            if user is None or not user.is_active or not password_valid:
                self._audit.append(
                    connection,
                    action="auth.login",
                    target="session",
                    result="denied",
                    reason="invalid_credentials",
                    actor_username=normalized_username or None,
                    correlation_id=correlation_id,
                )
                return None

            token = generate_token()
            expires_at = to_utc_iso(
                utc_now() + timedelta(seconds=self._settings.session_ttl_seconds)
            )
            self._sessions.create(
                connection,
                user_id=user.id,
                token_hash=hash_token(token),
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
            session = self._sessions.get_active_by_token_hash(connection, hash_token(token))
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
            self._sessions.revoke(connection, hash_token(token))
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

    def create_user(self, *, username: str, password: str, role: str) -> AuthUser:
        normalized_username = username.strip()
        if not normalized_username or len(normalized_username) > 64:
            raise AppError("VALIDATION_FAILED", "Username must be between 1 and 64 characters.")
        if role not in VALID_ROLES:
            raise AppError("VALIDATION_FAILED", "Role must be 'admin' or 'analyst'.")
        if len(password) < 12:
            raise AppError("VALIDATION_FAILED", "Password must be at least 12 characters.")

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
                actor_username="cli",
                role="admin",
                reason="created through management CLI",
            )
            return self._to_auth_user(user)

    @staticmethod
    def _to_auth_user(user: UserRecord) -> AuthUser:
        return AuthUser(id=user.id, username=user.username, role=user.role)
