"""Seed the versioned rule catalogue into the database (D-19)."""

from __future__ import annotations

from collections.abc import Sequence

from evidence_desk.core.time import now_iso
from evidence_desk.db.database import Database
from evidence_desk.engine.catalogue import CatalogueRule, load_default_catalogue
from evidence_desk.repositories.rules import insert_missing_rules


def seed_rule_catalogue(database: Database, rules: Sequence[CatalogueRule] | None = None) -> int:
    """Insert catalogue rules whose ``(code, version)`` is not stored yet.

    Existing rows are never updated, so repeated startups are idempotent. The
    packaged catalogue is validated first; an invalid catalogue stops startup.
    Returns the number of rules inserted.
    """
    catalogue = load_default_catalogue() if rules is None else rules
    with database.transaction() as connection:
        return insert_missing_rules(connection, catalogue, timestamp=now_iso())
