from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

import main
from topology import build_topology


def test_workspace_views_are_scoped_to_verified_org(monkeypatch):
    monkeypatch.setattr(main, "get_org_id_for_request", AsyncMock(return_value="org-a"))
    policies = AsyncMock(return_value=[{"policy_id": "p1"}])
    events = AsyncMock(return_value=[{"agent_id": "observed", "session_id": "s1"}])
    versions = AsyncMock(return_value=[{"agent_id": "registered"}])
    isolations = AsyncMock(return_value=[{"agent_id": "observed"}])
    monkeypatch.setattr(main.supabase_audit_client, "list_org_policies", policies)
    monkeypatch.setattr(main.supabase_audit_client, "get_recent_events", events)
    monkeypatch.setattr(main.supabase_audit_client, "list_agent_governance_versions", versions)
    monkeypatch.setattr(main.supabase_audit_client, "list_agent_isolations", isolations)
    client = TestClient(main.app)
    assert client.get("/v1/org/policies?org_id=org-b").json()["org_id"] == "org-a"
    policies.assert_awaited_once_with(org_id="org-a")
    graph = client.get("/v1/topology?org_id=org-b").json()
    assert graph["org_id"] == "org-a"
    assert graph["isolated_agent_ids"] == ["observed"]
    events.assert_awaited_once_with(limit=500, org_id="org-a", strict=True)
    versions.assert_awaited_once_with(org_id="org-a", limit=500)
    isolations.assert_awaited_once_with(org_id="org-a", active_only=True)
    assert any(n.get("agent_id") == "registered" and n["risk_band"] == "unknown" for n in graph["nodes"])


def test_workspace_views_require_key_and_report_storage_failure(monkeypatch):
    monkeypatch.setattr(main, "ALLOW_ANONYMOUS_DEMO", False)
    client = TestClient(main.app)
    assert client.get("/v1/topology").status_code == 401
    assert client.get("/v1/org/policies").status_code == 401
    monkeypatch.setattr(main, "get_org_id_for_request", AsyncMock(return_value="org-a"))
    monkeypatch.setattr(main.supabase_audit_client, "list_org_policies", AsyncMock(side_effect=RuntimeError()))
    monkeypatch.setattr(main.supabase_audit_client, "get_recent_events", AsyncMock(side_effect=RuntimeError()))
    assert client.get("/v1/topology").status_code == 503
    assert client.get("/v1/org/policies").status_code == 503


def test_registered_agent_without_events_is_visible():
    graph = build_topology([], agents=[{"agent_id": "idle"}])
    assert graph["summary"]["agents"] == 1
    assert graph["nodes"][0]["risk_band"] == "unknown"
