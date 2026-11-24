"""Seed the versioned rule catalogue into the database (D-19)."""

from __future__ import annotations

from collections.abc import Sequence

from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.catalogue import CatalogueRule, load_default_catalogue
from evidence_desk.engine.models import Rule
from evidence_desk.engine.rules import build_rule
from evidence_desk.repositories.rules import RuleRecord, insert_missing_rules


def seed_rule_catalogue(database: Database, rules: Sequence[CatalogueRule] | None = None) -> int:
    """Insert catalogue rules whose ``(code, version)`` is not stored yet.

    Existing rows are never updated, so repeated startups are idempotent. The
    packaged catalogue is validated first; an invalid catalogue stops startup.
    Returns the number of rules inserted.
    """
    catalogue = load_default_catalogue() if rules is None else rules
    with database.transaction() as connection:
        return insert_missing_rules(connection, catalogue, timestamp=now_iso())


def rule_from_record(record: RuleRecord) -> Rule:
    """Convert a stored active rule into the engine's :class:`Rule`."""
    return build_rule(
        rule_id=record.id,
        code=record.code,
        name=record.name,
        version=record.version,
        weight=record.weight,
        event_types=record.event_types,
        fields=record.fields,
        keywords=record.keywords,
    )
