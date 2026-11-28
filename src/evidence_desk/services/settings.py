"""Score threshold reads and the two-step, signed threshold change (D-21, D-24).

The review step issues a confirmation token bound to the Admin, the stored
value and the proposed value. The confirm step re-verifies that token on the
server, so a client-side confirmation is never trusted on its own.

Token format (contracts/application.md §2)::

    base64url(payload) + "." + hex(HMAC-SHA256(secret_key, payload))
    payload = json({"uid", "old", "new", "exp"}), exp = now + 300 s

``exp`` is a Unix timestamp in whole seconds (UTC).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from evidence_desk.core.errors import AppError, AuthorizationError
from evidence_desk.core.time import to_utc_iso, utc_now
from evidence_desk.db.database import Database
from evidence_desk.repositories.audit import AuditRepository
from evidence_desk.repositories.settings import (
    MAX_SCORE_THRESHOLD,
    MIN_SCORE_THRESHOLD,
    compare_and_set_score_threshold,
    get_score_threshold,
)
from evidence_desk.services.auth import AuthUser

Clock = Callable[[], datetime]

CONFIRMATION_TTL_SECONDS = 300
# A genuine token is well under 200 characters; anything longer is rejected
# before any decoding work is done.
MAX_TOKEN_LENGTH = 512
_PAYLOAD_PATTERN = re.compile(r"[A-Za-z0-9_-]+")
_SIGNATURE_PATTERN = re.compile(r"[0-9a-f]{64}")
_THRESHOLD_PATTERN = re.compile(r"[0-9]{1,3}")
_PAYLOAD_KEYS = ("uid", "old", "new", "exp")


def invalid_threshold() -> AppError:
    return AppError(
        "INVALID_THRESHOLD",
        f"Enter a whole number from {MIN_SCORE_THRESHOLD} to {MAX_SCORE_THRESHOLD}.",
        status_code=422,
    )


def confirmation_expired() -> AppError:
    return AppError(
        "CONFIRMATION_EXPIRED",
        "This confirmation has expired. Review the change again.",
        status_code=409,
    )


def stale_confirmation() -> AppError:
    return AppError(
        "STALE_CONFIRMATION",
        "The threshold changed after this confirmation was issued. Review the change again.",
        status_code=409,
    )


def invalid_confirmation() -> AppError:
    # Ratified in application.md §6.
    # application.md §2 lists no code for a bad signature, a
    # malformed token or a token issued to another user. They are refused with
    # the generic 403 FORBIDDEN, the same answer as any other denied action.
    return AuthorizationError("This confirmation is not valid.")


def parse_threshold(raw: str) -> int:
    """Parse a submitted threshold: a whole number from 1 to 50, else INVALID_THRESHOLD."""
    value = raw.strip()
    if not _THRESHOLD_PATTERN.fullmatch(value):
        raise invalid_threshold()
    threshold = int(value)
    if not MIN_SCORE_THRESHOLD <= threshold <= MAX_SCORE_THRESHOLD:
        raise invalid_threshold()
    return threshold


@dataclass(frozen=True, slots=True)
class ConfirmationPayload:
    uid: int
    old: int
    new: int
    exp: int

    @property
    def expires_at(self) -> str:
        return to_utc_iso(datetime.fromtimestamp(self.exp, tz=UTC))


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(secret_key: str, payload: bytes) -> str:
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def issue_confirmation_token(
    secret_key: str, *, uid: int, old: int, new: int, now: datetime
) -> str:
    exp = int(now.timestamp()) + CONFIRMATION_TTL_SECONDS
    payload = json.dumps(
        {"uid": uid, "old": old, "new": new, "exp": exp}, separators=(",", ":")
    ).encode("utf-8")
    return f"{_b64encode(payload)}.{_sign(secret_key, payload)}"


def verify_confirmation_signature(secret_key: str, token: str) -> ConfirmationPayload:
    """Return the payload of an authentic token, or raise ``invalid_confirmation``.

    Only the signature and the payload shape are checked here; expiry, the
    bound user and the stored value are checked by the caller in contract order.
    """
    if not token or len(token) > MAX_TOKEN_LENGTH or token.count(".") != 1:
        raise invalid_confirmation()
    encoded, signature = token.split(".")
    if not _PAYLOAD_PATTERN.fullmatch(encoded) or not _SIGNATURE_PATTERN.fullmatch(signature):
        raise invalid_confirmation()
    try:
        payload = _b64decode(encoded)
    except (binascii.Error, ValueError):
        raise invalid_confirmation() from None
    # Reject non-canonical encodings so exactly one token string maps to a payload.
    if _b64encode(payload) != encoded:
        raise invalid_confirmation()
    if not hmac.compare_digest(_sign(secret_key, payload), signature):
        raise invalid_confirmation()
    try:
        data = json.loads(payload)
    except (UnicodeDecodeError, ValueError):
        raise invalid_confirmation() from None
    if (
        not isinstance(data, dict)
        or set(data) != set(_PAYLOAD_KEYS)
        or not all(_is_int(data[key]) for key in _PAYLOAD_KEYS)
    ):
        raise invalid_confirmation()
    return ConfirmationPayload(uid=data["uid"], old=data["old"], new=data["new"], exp=data["exp"])


@dataclass(frozen=True, slots=True)
class ThresholdReview:
    """The outcome of the review step. ``token`` is None when nothing would change."""

    current: int
    proposed: int
    token: str | None
    expires_at: str | None


class ThresholdService:
    """Reads the score threshold and applies Admin-confirmed changes."""

    def __init__(
        self,
        database: Database,
        secret_key: str,
        *,
        clock: Clock = utc_now,
        audit: AuditRepository | None = None,
    ) -> None:
        self._database = database
        self._secret_key = secret_key
        self._clock = clock
        self._audit = audit or AuditRepository()

    def current_threshold(self) -> int:
        with self._database.connect() as connection:
            return get_score_threshold(connection)

    def review(self, admin: AuthUser, raw_value: str) -> ThresholdReview:
        """Validate a proposed value and issue a signed confirmation token."""
        proposed = parse_threshold(raw_value)
        current = self.current_threshold()
        if proposed == current:
            return ThresholdReview(current=current, proposed=proposed, token=None, expires_at=None)
        token = issue_confirmation_token(
            self._secret_key, uid=admin.id, old=current, new=proposed, now=self._clock()
        )
        expires_at = verify_confirmation_signature(self._secret_key, token).expires_at
        return ThresholdReview(
            current=current, proposed=proposed, token=token, expires_at=expires_at
        )

    def confirm(self, admin: AuthUser, token: str, *, correlation_id: str) -> ConfirmationPayload:
        """Apply a confirmed change. The caller has already checked the role and CSRF.

        Checks run in contract order: signature, expiry, bound user, stored value.
        The update and its audit event share one transaction.
        """
        payload = self._verify(admin, token, correlation_id=correlation_id, check_expiry=True)
        if not MIN_SCORE_THRESHOLD <= payload.new <= MAX_SCORE_THRESHOLD:
            self._record_failure(admin, payload, "INVALID_THRESHOLD", correlation_id)
            raise invalid_threshold()
        with self._database.transaction() as connection:
            applied = compare_and_set_score_threshold(
                connection,
                expected=payload.old,
                value=payload.new,
                updated_by=admin.id,
                timestamp=to_utc_iso(self._clock()),
            )
            if applied:
                self._audit.append(
                    connection,
                    action="config.threshold.change",
                    result="success",
                    target="score_threshold",
                    actor_user_id=admin.id,
                    actor_username=admin.username,
                    role=admin.role,
                    correlation_id=correlation_id,
                    metadata={"old_value": payload.old, "new_value": payload.new},
                )
        if not applied:
            self._record_failure(admin, payload, "STALE_CONFIRMATION", correlation_id)
            raise stale_confirmation()
        return payload

    def cancel(self, admin: AuthUser, token: str, *, correlation_id: str) -> ConfirmationPayload:
        """Record a cancelled change. Nothing is written to settings.

        The signature and bound user are still verified so the audited values
        are the ones the server issued. Expiry and staleness are not enforced
        because cancelling changes nothing.
        """
        payload = self._verify(admin, token, correlation_id=correlation_id, check_expiry=False)
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="config.threshold.cancel",
                result="success",
                target="score_threshold",
                actor_user_id=admin.id,
                actor_username=admin.username,
                role=admin.role,
                correlation_id=correlation_id,
                metadata={"old_value": payload.old, "proposed_value": payload.new},
            )
        return payload

    def _verify(
        self, admin: AuthUser, token: str, *, correlation_id: str, check_expiry: bool
    ) -> ConfirmationPayload:
        try:
            payload = verify_confirmation_signature(self._secret_key, token)
        except AppError as exc:
            self._record_failure(admin, None, exc.code, correlation_id)
            raise
        if check_expiry and int(self._clock().timestamp()) >= payload.exp:
            self._record_failure(admin, payload, "CONFIRMATION_EXPIRED", correlation_id)
            raise confirmation_expired()
        if payload.uid != admin.id:
            self._record_failure(admin, payload, "FORBIDDEN", correlation_id)
            raise invalid_confirmation()
        return payload

    def _record_failure(
        self,
        admin: AuthUser,
        payload: ConfirmationPayload | None,
        reason: str,
        correlation_id: str,
    ) -> None:
        # Ratified in application.md §6.
        # application.md §4 lists only `success` for
        # config.threshold.change, but D-25 requires every denial to be audited.
        # A rejected confirmation is recorded under the same action with
        # result `failure` and the error code as the reason. Old and new values
        # are recorded only when the token signature was valid.
        metadata = None if payload is None else {"old_value": payload.old, "new_value": payload.new}
        with self._database.transaction() as connection:
            self._audit.append(
                connection,
                action="config.threshold.change",
                result="failure",
                target="score_threshold",
                reason=reason,
                actor_user_id=admin.id,
                actor_username=admin.username,
                role=admin.role,
                correlation_id=correlation_id,
                metadata=metadata,
            )
