import asyncio
import hashlib
import json
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

import main
from agent_credentials import issue_token, verify_token
from governance_gate import decide
from pulse_sdk import PulseGuard, PulseCircuitTrippedException

SECRET = "a" * 32


def test_agent_tokens_are_bound_to_tenant_agent_and_version():
    token = issue_token(SECRET, org_id="a", agent_id="bot", agent_version="1", ttl=60)
    assert verify_token(SECRET, token, org_id="a", agent_id="bot", agent_version="1")
    assert not verify_token(SECRET, token, org_id="b", agent_id="bot", agent_version="1")
    assert not verify_token(SECRET, token, org_id="a", agent_id="other", agent_version="1")
    assert not verify_token(SECRET, token + "x", org_id="a", agent_id="bot", agent_version="1")
    assert not verify_token(SECRET, token, org_id="a", agent_id="bot", agent_version="2")


class Storage:
    def __init__(self):
        self.get_circuit_breaker_state = AsyncMock(return_value={"state": "closed"})
        self.get_agent_isolation = AsyncMock(return_value=None)
        self.get_agent_governance_version = AsyncMock(return_value={
            "approval_status": "approved", "scope": ["READ:records"]
        })
        self.list_org_policies = AsyncMock(return_value=[])


def run_decision(storage, **overrides):
    args = dict(org_id="a", agent_id="bot", agent_version="1", operation="READ",
                tool_name="records", arguments={"args": [], "kwargs": {}}, storage=storage)
    args.update(overrides)
    return asyncio.run(decide(**args))


def test_gate_requires_scope_and_tenant_lookups():
    storage = Storage()
    assert run_decision(storage)[0] == 200
    storage.get_agent_isolation.assert_awaited_once_with(org_id="a", agent_id="bot")
    storage.get_agent_governance_version.assert_awaited_once_with(
        org_id="a", agent_id="bot", agent_version="1")
    assert run_decision(storage, tool_name="other")[0] == 403
    assert run_decision(storage, operation="DELETE")[0] == 403


@pytest.mark.parametrize("condition", ["breaker", "isolation", "approval", "policy"])
def test_gate_denies_unsafe_states(condition):
    storage = Storage()
    if condition == "breaker":
        storage.get_circuit_breaker_state.return_value = {"state": "open"}
    elif condition == "isolation":
        storage.get_agent_isolation.return_value = {"released_at": None}
    elif condition == "approval":
        storage.get_agent_governance_version.return_value = {"approval_status": "pending"}
    else:
        storage.list_org_policies.return_value = [
            {"rules": [{"field": "input", "match": "secret", "action": "block"}]}
        ]
    assert run_decision(storage, arguments={"value": "secret"})[0] in {403, 423}


def test_gate_propagates_storage_failure():
    storage = Storage()
    storage.list_org_policies.side_effect = RuntimeError("offline")
    with pytest.raises(RuntimeError):
        run_decision(storage)


def test_authorization_requires_audit_and_matching_token(monkeypatch):
    monkeypatch.setattr(main, "AGENT_TOKEN_SECRET", SECRET)
    monkeypatch.setattr(main, "PULSE_DURABLE_ISOLATION_ENABLED", True)
    monkeypatch.setattr(main, "PULSE_DURABLE_CIRCUIT_BREAKER_ENABLED", True)
    monkeypatch.setattr(main, "SHADOW_MODE", False)
    monkeypatch.setattr(main, "get_org_id_for_request", AsyncMock(return_value="a"))
    monkeypatch.setattr(main, "decide", AsyncMock(return_value=(200, "Authorized")))
    audit = AsyncMock(side_effect=RuntimeError("offline"))
    monkeypatch.setattr(main.supabase_audit_client, "append_authorization", audit)
    monkeypatch.setattr(main.supabase_audit_client, "insert_ai_event", AsyncMock(return_value=True))
    token = issue_token(SECRET, org_id="a", agent_id="bot", agent_version="1", ttl=60)
    payload = dict(agent_id="bot", agent_version="1", operation="READ", tool_name="records", arguments={})
    client = TestClient(main.app)
    assert client.post("/v1/authorize", json=payload).status_code == 401
    assert client.post("/v1/authorize", json=payload, headers={"x-agent-token": token}).status_code == 503
    audit.side_effect = None
    audit.return_value = {"ledger_sequence": 1, "row_hash": "abc"}
    response = client.post("/v1/authorize", json=payload, headers={"x-agent-token": token})
    assert response.status_code == 200
    assert response.json()["allowed"] is True


@pytest.mark.parametrize("asynchronous", [False, True])
def test_sdk_denial_happens_before_side_effect(asynchronous):
    guard = PulseGuard("https://example.test", "bot", fail_open=True, agent_version="1", agent_token="token")
    guard._client.close()
    guard._client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(403)))
    effects = []
    if asynchronous:
        @guard.authorized("READ", tool_name="records")
        async def tool():
            effects.append(1)
        with pytest.raises(PulseCircuitTrippedException):
            asyncio.run(tool())
    else:
        @guard.authorized("READ", tool_name="records")
        def tool():
            effects.append(1)
        with pytest.raises(PulseCircuitTrippedException):
            tool()
    assert effects == []
    guard.close()


def test_scoped_dashboard_key_cannot_access_global_or_other_tenant(monkeypatch):
    monkeypatch.setattr(main, "PULSE_ADMIN_KEYS_JSON", json.dumps([
        {"user_id": "admin-a", "role": "admin", "org_id": "a", "key": "scoped-key"}
    ]))
    headers = {"x-admin-api-key": "scoped-key"}
    client = TestClient(main.app)
    assert client.get("/admin/whoami", headers=headers).status_code == 200
    assert client.get("/agents", headers=headers).status_code == 403
    assert client.get("/org/policies?org_id=b", headers=headers).status_code == 403
    assert client.post("/agents/bot/isolate", json={"org_id": "b"}, headers=headers).status_code == 403
    assert client.post("/circuit-breaker/close", json={}, headers=headers).status_code == 403

def test_sdk_executes_only_after_matching_approval():
    guard = PulseGuard("https://example.test", "bot", agent_version="1", agent_token="token")
    guard._client.close()
    events = []
    def authorize(request):
        body = json.loads(request.content)
        assert request.headers["x-agent-token"] == "token"
        from governance_gate import arguments_digest
        events.append("authorized")
        return httpx.Response(200, json={"allowed": True, "request_id": "r1",
            "arguments_sha256": arguments_digest(body["arguments"])})
    guard._client = httpx.Client(transport=httpx.MockTransport(authorize))
    @guard.authorized("READ", tool_name="records")
    def tool(value):
        events.append("executed")
        return value
    assert tool("hello") == "hello"
    assert events == ["authorized", "executed"]
    guard.close()


def test_chat_requires_agent_identity_before_upstream(monkeypatch):
    monkeypatch.setattr(main, "get_org_from_api_key", AsyncMock(return_value={"org_id": "a"}))
    response = TestClient(main.app).post("/v1/chat/completions", json={"messages": []})
    assert response.status_code == 401
