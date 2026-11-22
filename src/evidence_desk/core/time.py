"""UTC time helpers with a single serialization format."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


def to_utc_iso(value: datetime) -> str:
    """Serialize an aware datetime as a sortable UTC ISO-8601 string."""
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def now_iso() -> str:
    return to_utc_iso(utc_now())


def parse_iso8601_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp and normalize it to UTC.

    A timezone is mandatory. Naive timestamps are rejected rather than guessed.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty string")
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = f"{normalized[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("timestamp is not valid ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include an explicit timezone")
    return parsed.astimezone(UTC)
