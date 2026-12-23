import json
from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient

import main
from audit import SupabaseAuditClient
from unittest.mock import patch
import asyncio


def test_decision_history_respects_scoped_admin(monkeypatch):
    monkeypatch.setattr(main, "PULSE_ADMIN_KEYS_JSON", json.dumps([
        {"user_id": "a", "role": "admin", "org_id": "org-a", "key": "key-a"}
    ]))
    listing = AsyncMock(return_value=[{"ledger_sequence": 3, "status": "allowed"}])
    monkeypatch.setattr(main.supabase_audit_client, "list_authorizations", listing)
    client = TestClient(main.app)
    headers = {"x-admin-api-key": "key-a"}
    assert client.get("/admin/authorization-ledger?org_id=org-b", headers=headers).status_code == 403
    assert client.get("/admin/authorization-ledger?org_id=org-a").status_code == 401
    response = client.get("/admin/authorization-ledger?org_id=org-a&limit=1&before=4", headers=headers)
    assert response.status_code == 200
    assert response.json()["next_before"] == 3
    listing.assert_awaited_once_with(org_id="org-a", limit=1, before=4)


def test_decision_history_omits_unlisted_payload_fields():
    original = httpx.AsyncClient
    payload = {"org_id": "a", "agent_id": "bot", "status": "allowed", "arguments": "private"}
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=[
        {"ledger_sequence": 1, "row_hash": "hash", "payload": json.dumps(payload)}
    ]))
    with patch("audit.httpx.AsyncClient", side_effect=lambda **kw: original(transport=transport)):
        rows = asyncio.run(SupabaseAuditClient("https://db.test", "key").list_authorizations(org_id="a", limit=10))
    assert "arguments" not in rows[0]
    assert "payload" not in rows[0]
