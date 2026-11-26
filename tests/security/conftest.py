"""A signed-in Analyst and their case for the security tests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from evidence_desk.db.database import Database
from evidence_desk.services.auth import AuthUser
from tests.conftest import login
from tests.security.helpers import create_case


@dataclass(frozen=True)
class OwnedCase:
    database: Database
    owner: AuthUser
    number: str


@pytest.fixture
def owned_case(app: FastAPI, client: TestClient, create_user: Callable[..., AuthUser]) -> OwnedCase:
    owner = create_user(username="owner", role="analyst")
    assert login(client, username=owner.username).status_code == 303
    return OwnedCase(app.state.database, owner, create_case(client))
