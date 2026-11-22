"""Trusted-manifest parsing and artifact verification.

The manifest schema below is a provisional v1 baseline. The team must ratify it
in the decision log before upload handling depends on it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidence_desk.engine.hashing import sha256_file

_SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


class ManifestError(ValueError):
    """Raised when a manifest is missing required data or is malformed."""


@dataclass(frozen=True, slots=True)
class Manifest:
    schema_version: str
    artifact_filename: str
    expected_sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    actual_sha256: str
    expected_sha256: str
    matches: bool

    @property
    def status(self) -> str:
        return "verified" if self.matches else "rejected"


def parse_manifest(payload: str | bytes | dict[str, Any]) -> Manifest:
    """Validate and normalize a manifest payload."""
    data: Any
    if isinstance(payload, bytes):
        data = _load_json(payload.decode("utf-8"))
    elif isinstance(payload, str):
        data = _load_json(payload)
    else:
        data = payload
    if not isinstance(data, dict):
        raise ManifestError("manifest must be a JSON object")

    schema_version = _required_string(data, "schema_version")
    artifact_filename = _required_string(data, "artifact_filename")
    expected_sha256 = _required_string(data, "expected_sha256").lower()
    if not _SHA256_PATTERN.fullmatch(expected_sha256):
        raise ManifestError("expected_sha256 must be a 64-character lowercase hex digest")

    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ManifestError("metadata must be an object when present")

    return Manifest(
        schema_version=schema_version,
        artifact_filename=artifact_filename,
        expected_sha256=expected_sha256,
        metadata=metadata,
    )


def verify_artifact(artifact_path: Path, manifest: Manifest) -> VerificationResult:
    """Compare the artifact bytes with the separately supplied expected digest."""
    actual = sha256_file(artifact_path)
    return VerificationResult(
        actual_sha256=actual,
        expected_sha256=manifest.expected_sha256,
        matches=actual == manifest.expected_sha256,
    )


def _load_json(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ManifestError("manifest is not valid JSON") from exc


def _required_string(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ManifestError(f"manifest field '{key}' must be a non-empty string")
    return value.strip()
