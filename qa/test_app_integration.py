"""Application-level checks for real FastAPI routing and tenant boundaries.

These tests import the actual application. External persistence calls are
replaced at the boundary; no live service or production credentials are used.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "SYNTHESIS_ENABLED", False)
    return TestClient(main.app)


def _set_admin_key(monkeypatch, *, org_id: str, role: str = "operator") -> None:
    monkeypatch.setattr(
        main,
        "PULSE_ADMIN_KEYS_JSON",
        json.dumps(
            [{"key": "fei-test-admin-key", "user_id": "fei-test-user",
              "role": role, "org_id": org_id}]
        ),
    )
    monkeypatch.setattr(main, "PULSE_ADMIN_API_KEY", "")


def test_sensitive_route_rejects_missing_admin_credential(client, monkeypatch) -> None:
    async def fake_list(**kwargs):
        return []

    monkeypatch.setattr(main, "_list_agent_isolations", fake_list)
    response = client.get("/agents/isolated")
    assert response.status_code == 401


def test_sensitive_route_accepts_configured_dashboard_principal(client, monkeypatch) -> None:
    _set_admin_key(monkeypatch, org_id="org-a")

    async def fake_list(**kwargs):
        return []

    monkeypatch.setattr(main, "_list_agent_isolations", fake_list)
    response = client.get(
        "/agents/isolated",
        headers={"X-Admin-API-Key": "fei-test-admin-key"},
    )
    assert response.status_code == 200
    assert response.json()["isolated_agents"] == []


def test_isolated_agent_list_is_scoped_to_authenticated_principal(client, monkeypatch) -> None:
    _set_admin_key(monkeypatch, org_id="org-a")
    observed = {}

    async def fake_list(*, active_only=True, org_id=None):
        observed["org_id"] = org_id
        return []

    monkeypatch.setattr(main, "_list_agent_isolations", fake_list)
    response = client.get(
        "/agents/isolated?active_only=false",
        headers={"X-Admin-API-Key": "fei-test-admin-key"},
    )

    assert response.status_code == 200
    assert observed["org_id"] == "org-a", (
        "Tenant boundary failure: authenticated principal is org-a, "
        f"but isolation query used org_id={observed.get('org_id')!r}."
    )

def test_isolated_agent_list_rejects_cross_tenant_query(client, monkeypatch) -> None:
    _set_admin_key(monkeypatch, org_id="org-a")

    async def fake_list(*, active_only=True, org_id=None):
        return []

    monkeypatch.setattr(main, "_list_agent_isolations", fake_list)
    response = client.get(
        "/agents/isolated?org_id=org-b",
        headers={"X-Admin-API-Key": "fei-test-admin-key"},
    )

    assert response.status_code == 403
