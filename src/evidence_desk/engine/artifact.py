"""Artifact format v1 parser (contract ``artifact-and-manifest.md`` §1).

Pure engine code: no database, HTTP or settings access. File-level problems
raise :class:`ArtifactRejected` and nothing is returned. Problems with a single
record quarantine that record only (D-09). Deduplication (§1.6) is a separate
step in :mod:`evidence_desk.engine.timeline`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from evidence_desk.engine.models import EventType, FieldWarning, SkippedRecord, TimelineEvent
from evidence_desk.engine.timeline import compute_fingerprint

ARTIFACT_FORMAT: Final = "evidencedesk.browser-artifact"
SCHEMA_VERSION: Final = "1"
MAX_ARTIFACT_BYTES: Final = 2 * 1024 * 1024
MAX_EVENTS: Final = 5_000
MAX_PROFILE_LABEL_CHARS: Final = 200
MAX_URL_CHARS: Final = 2_048
MAX_RECORD_ID_CHARS: Final = 64
# SQLite INTEGER is a signed 64-bit value.
MAX_SIZE_BYTES: Final = 2**63 - 1

MIN_EVENT_TIME: Final = datetime(2000, 1, 1, tzinfo=UTC)
MAX_EVENT_TIME: Final = datetime(2100, 1, 1, tzinfo=UTC)
_MIN_EPOCH: Final = int(MIN_EVENT_TIME.timestamp())
_MAX_EPOCH: Final = int(MAX_EVENT_TIME.timestamp())

# Any integer literal longer than this is far outside every valid range. Not
# calling int() on it also avoids CPython's 4,300-digit conversion limit.
_MAX_INT_DIGITS: Final = 20

# File-level rejection codes (§1.1).
EMPTY_FILE: Final = "EMPTY_FILE"
FILE_TOO_LARGE: Final = "FILE_TOO_LARGE"
NOT_UTF8: Final = "NOT_UTF8"
INVALID_JSON: Final = "INVALID_JSON"
INVALID_STRUCTURE: Final = "INVALID_STRUCTURE"
UNSUPPORTED_SCHEMA: Final = "UNSUPPORTED_SCHEMA"
TOO_MANY_EVENTS: Final = "TOO_MANY_EVENTS"

# Quarantine reason codes (§1.4).
INVALID_RECORD: Final = "INVALID_RECORD"
MISSING_TYPE: Final = "MISSING_TYPE"
UNKNOWN_EVENT_TYPE: Final = "UNKNOWN_EVENT_TYPE"
MISSING_TIMESTAMP: Final = "MISSING_TIMESTAMP"
INVALID_TIMESTAMP: Final = "INVALID_TIMESTAMP"
NAIVE_TIMESTAMP: Final = "NAIVE_TIMESTAMP"
TIMESTAMP_OUT_OF_RANGE: Final = "TIMESTAMP_OUT_OF_RANGE"
MISSING_URL: Final = "MISSING_URL"
INVALID_URL: Final = "INVALID_URL"

# Field warning code (§1.2).
INVALID_OPTIONAL_FIELD: Final = "INVALID_OPTIONAL_FIELD"

EVENT_TYPE_ALIASES: Final[dict[str, EventType]] = {
    "visit": "visit",
    "visits": "visit",
    "history": "visit",
    "page_visit": "visit",
    "download": "download",
    "downloads": "download",
    "bookmark": "bookmark",
    "bookmarks": "bookmark",
    "favorite": "bookmark",
    "favourite": "bookmark",
}

# Field warnings are reported in the §1.2 table order.
_WARNING_FIELD_ORDER: Final = (
    "record_id",
    "title",
    "filename",
    "mime_type",
    "bytes",
    "state",
    "folder",
)

# Optional text fields per type, with their maximum length in characters (§1.2).
_OPTIONAL_TEXT_FIELDS: Final[dict[EventType, tuple[tuple[str, int], ...]]] = {
    "visit": (("title", 500),),
    "download": (("filename", 255), ("mime_type", 100), ("state", 32)),
    "bookmark": (("title", 500), ("folder", 500)),
}

# Ratified in artifact-and-manifest.md §5.
# §1.5 says "ISO-8601 string" without naming a profile. We accept
# the extended form shown in the contract examples (date, "T", HH:MM:SS,
# optional fraction, optional Z/z or ±HH:MM). Other ISO-8601 spellings (basic
# format, week dates, date only, missing seconds, space separator) are
# INVALID_TIMESTAMP. Fractions finer than a microsecond are truncated to
# microseconds by datetime; raw_time keeps the full original value.
_ISO_TIMESTAMP: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
    r"(?P<tz>[Zz]|[+-][0-9]{2}:[0-9]{2})?"
)


class ArtifactRejected(ValueError):
    """The whole file is rejected (§1.1). Nothing from it may be stored."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class ParsedArtifact:
    """Validated, normalised content of one artifact, before deduplication."""

    profile_label: str | None
    source_timezone: str | None
    events: tuple[TimelineEvent, ...]
    quarantined: tuple[SkippedRecord, ...]
    warnings: tuple[FieldWarning, ...]


class _OversizedInt:
    """Stands in for a JSON integer literal too long to be valid anywhere."""

    __slots__ = ()


_OVERSIZED_INT: Final = _OversizedInt()


class _Quarantine(Exception):
    """Internal signal: quarantine the current record with this reason."""

    def __init__(self, reason_code: str, field: str | None) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code
        self.field = field


def format_byte_limit(limit: int) -> str:
    """Human-readable size limit, e.g. ``2 MiB``, ``1.5 MiB`` or ``512 KiB``."""
    for unit, size in (("MiB", 1024 * 1024), ("KiB", 1024)):
        if limit >= size:
            return f"{limit / size:.2f}".rstrip("0").rstrip(".") + f" {unit}"
    return f"{limit} bytes"


def parse_artifact(payload: bytes, *, max_bytes: int = MAX_ARTIFACT_BYTES) -> ParsedArtifact:
    """Validate and normalise an artifact. Hash the bytes before calling this.

    ``max_bytes`` defaults to the contract limit (D-18, 2 MiB); the intake
    service passes the configured ``max_upload_bytes`` so both checks agree.
    """
    if not payload:
        raise ArtifactRejected(EMPTY_FILE, "The artifact file is empty.")
    if len(payload) > max_bytes:
        raise ArtifactRejected(
            FILE_TOO_LARGE, f"The artifact file is larger than {format_byte_limit(max_bytes)}."
        )
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ArtifactRejected(NOT_UTF8, "The artifact file is not valid UTF-8.") from None
    data = _load_json(text)
    if not isinstance(data, dict):
        raise ArtifactRejected(INVALID_STRUCTURE, "The artifact top level must be a JSON object.")
    if data.get("format") != ARTIFACT_FORMAT or data.get("schema_version") != SCHEMA_VERSION:
        raise ArtifactRejected(UNSUPPORTED_SCHEMA, "The artifact format or schema is unsupported.")

    profile_label = _profile_label(data.get("profile_label"))
    source_timezone, zone = _source_timezone(data.get("source_timezone"))

    records = data.get("events")
    if not isinstance(records, list):
        raise ArtifactRejected(INVALID_STRUCTURE, "The artifact 'events' field must be an array.")
    if len(records) > MAX_EVENTS:
        raise ArtifactRejected(TOO_MANY_EVENTS, "The artifact has more than 5,000 events.")

    events: list[TimelineEvent] = []
    quarantined: list[SkippedRecord] = []
    warnings: list[FieldWarning] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            quarantined.append(SkippedRecord(index, None, INVALID_RECORD))
            continue
        record_id = _text(record.get("record_id"), MAX_RECORD_ID_CHARS)
        try:
            event, record_warnings = _parse_record(index, record, zone)
        except _Quarantine as exc:
            quarantined.append(SkippedRecord(index, record_id, exc.reason_code, exc.field))
            continue
        events.append(event)
        warnings.extend(record_warnings)

    return ParsedArtifact(
        profile_label=profile_label,
        source_timezone=source_timezone,
        events=tuple(events),
        quarantined=tuple(quarantined),
        warnings=tuple(warnings),
    )


def _load_json(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant, parse_int=_parse_int)
    except (ValueError, RecursionError):
        raise ArtifactRejected(INVALID_JSON, "The artifact file is not valid JSON.") from None


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _parse_int(literal: str) -> int | _OversizedInt:
    if len(literal.lstrip("-")) > _MAX_INT_DIGITS:
        return _OVERSIZED_INT
    return int(literal)


def _text(value: Any, max_chars: int) -> str | None:
    """Return the trimmed string, or None if it is not valid text within the limit.

    Ratified in artifact-and-manifest.md §5.
    §1.2 does not cover strings that hold unpaired UTF-16
    surrogates (possible through ``\\ud800``-style JSON escapes). They cannot be
    encoded as UTF-8 for fingerprinting or storage, so they count as the wrong type.
    """
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if len(trimmed) > max_chars:
        return None
    try:
        trimmed.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return trimmed


def _profile_label(value: Any) -> str | None:
    # Ratified in artifact-and-manifest.md §5.
    # §1.1 does not say whether an explicit null counts as absent
    # or whether the label is trimmed. We treat null as absent and trim it like
    # event text fields (§1.2).
    if value is None:
        return None
    label = _text(value, MAX_PROFILE_LABEL_CHARS)
    if label is None:
        raise ArtifactRejected(
            INVALID_STRUCTURE, "The artifact 'profile_label' must be a string of at most 200 chars."
        )
    return label


def _source_timezone(value: Any) -> tuple[str | None, ZoneInfo | None]:
    # Ratified in artifact-and-manifest.md §5.
    # an explicit null is treated as absent. The name is not
    # trimmed: it must be exactly a name that zoneinfo accepts.
    if value is None:
        return None, None
    if isinstance(value, str):
        try:
            return value, ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            pass
    raise ArtifactRejected(
        INVALID_STRUCTURE, "The artifact 'source_timezone' is not a recognised IANA zone."
    )


def _parse_record(
    index: int,
    record: dict[str, Any],
    zone: ZoneInfo | None,
) -> tuple[TimelineEvent, list[FieldWarning]]:
    # Ratified in artifact-and-manifest.md §5.
    # §1.4 does not order the checks when a record breaks several
    # rules. We report the first failure in the §1.4 list order (type, then
    # timestamp, then URL).
    event_type = _event_type(record.get("type"))
    event_time_utc, raw_time = _timestamp(record.get("timestamp"), zone)
    url = _url(record.get("url"))

    warnings: list[FieldWarning] = []

    def optional_text(name: str, max_chars: int) -> str | None:
        # Ratified in artifact-and-manifest.md §5.
        # an explicit null is treated as missing, not as a wrong type.
        value = record.get(name)
        if value is None:
            return None
        text = _text(value, max_chars)
        if text is None:
            warnings.append(FieldWarning(index, name, INVALID_OPTIONAL_FIELD))
        return text

    source_record_id = optional_text("record_id", MAX_RECORD_ID_CHARS)
    texts = {name: optional_text(name, limit) for name, limit in _OPTIONAL_TEXT_FIELDS[event_type]}

    size_bytes: int | None = None
    if event_type == "download":
        raw_size = record.get("bytes")
        if raw_size is not None:
            # bool is a subclass of int, so it must be excluded explicitly.
            # Ratified in artifact-and-manifest.md §5.
            # §1.2 sets no upper bound; values above SQLite's
            # signed 64-bit INTEGER range are treated as invalid.
            if (
                isinstance(raw_size, int)
                and not isinstance(raw_size, bool)
                and 0 <= raw_size <= MAX_SIZE_BYTES
            ):
                size_bytes = raw_size
            else:
                warnings.append(FieldWarning(index, "bytes", INVALID_OPTIONAL_FIELD))

    filename = texts.get("filename")
    folder = texts.get("folder")
    event = TimelineEvent(
        # Ratified in artifact-and-manifest.md §5.
        # the engine has no DB IDs yet. Until persistence assigns
        # them, an event's ID is its 0-based record index as a string.
        id=str(index),
        event_type=event_type,
        url=url,
        title=texts.get("title"),
        event_time_utc=event_time_utc,
        record_index=index,
        source_record_id=source_record_id,
        raw_time=raw_time,
        filename=filename,
        folder=folder,
        mime_type=texts.get("mime_type"),
        size_bytes=size_bytes,
        state=texts.get("state"),
        fingerprint=compute_fingerprint(
            event_type, event_time_utc, url, filename=filename, folder=folder
        ),
    )
    warnings.sort(key=lambda warning: _WARNING_FIELD_ORDER.index(warning.field))
    return event, warnings


def _event_type(value: Any) -> EventType:
    # Ratified in artifact-and-manifest.md §5.
    # absent or null is MISSING_TYPE; anything else not in the
    # alias table (including a non-string or a blank string) is UNKNOWN_EVENT_TYPE.
    if value is None:
        raise _Quarantine(MISSING_TYPE, "type")
    if isinstance(value, str):
        canonical = EVENT_TYPE_ALIASES.get(value.strip().lower())
        if canonical is not None:
            return canonical
    raise _Quarantine(UNKNOWN_EVENT_TYPE, "type")


def _url(value: Any) -> str:
    # Ratified in artifact-and-manifest.md §5.
    # absent or null is MISSING_URL; a non-string, a blank string
    # or one over 2,048 characters is INVALID_URL.
    if value is None:
        raise _Quarantine(MISSING_URL, "url")
    url = _text(value, MAX_URL_CHARS)
    if not url:
        raise _Quarantine(INVALID_URL, "url")
    return url


def _timestamp(value: Any, zone: ZoneInfo | None) -> tuple[datetime, str]:
    """Return (aware UTC datetime, raw_time) or raise _Quarantine (§1.5)."""
    if value is None:
        raise _Quarantine(MISSING_TIMESTAMP, "timestamp")
    if value is _OVERSIZED_INT:
        raise _Quarantine(TIMESTAMP_OUT_OF_RANGE, "timestamp")
    if isinstance(value, bool):
        raise _Quarantine(INVALID_TIMESTAMP, "timestamp")
    if isinstance(value, int):
        if not _MIN_EPOCH <= value <= _MAX_EPOCH:
            raise _Quarantine(TIMESTAMP_OUT_OF_RANGE, "timestamp")
        return datetime.fromtimestamp(value, tz=UTC), str(value)
    if not isinstance(value, str):
        raise _Quarantine(INVALID_TIMESTAMP, "timestamp")

    text = value.strip()
    match = _ISO_TIMESTAMP.fullmatch(text)
    if match is None:
        raise _Quarantine(INVALID_TIMESTAMP, "timestamp")
    if match.group("tz") in ("Z", "z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise _Quarantine(INVALID_TIMESTAMP, "timestamp") from None
    if parsed.tzinfo is None:
        if zone is None:
            raise _Quarantine(NAIVE_TIMESTAMP, "timestamp")
        # fold=0 (the default) for ambiguous or non-existent local times (§1.5).
        parsed = parsed.replace(tzinfo=zone)
    try:
        utc = parsed.astimezone(UTC)
    except OverflowError:
        raise _Quarantine(TIMESTAMP_OUT_OF_RANGE, "timestamp") from None
    if not MIN_EVENT_TIME <= utc <= MAX_EVENT_TIME:
        raise _Quarantine(TIMESTAMP_OUT_OF_RANGE, "timestamp")
    return utc, value
