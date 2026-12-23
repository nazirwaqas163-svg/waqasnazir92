import asyncio
import hashlib
import json
import socket
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from audit import GENESIS_HASH, SupabaseAuditClient
from evaluation_service import evaluate_case
from session_store import SessionOwnershipError, SessionStore
from webhook_security import resolve_webhook_target
from webhook_engine import _deliver_once


def test_missing_nested_json_never_matches_null():
    case = dict(case_id="x", evaluator="json_field_equals", candidate_output={"a": 3},
                field="a.b", expected=None)
    assert not evaluate_case(case)["passed"]
    assert evaluate_case({**case, "candidate_output": {"a": {"b": None}}})["passed"]


def test_session_cannot_change_agent():
    store = SessionStore()
    store.record_turn("s", "a", "hello", "", org_id="org")
    with pytest.raises(SessionOwnershipError):
        store.record_turn("s", "b", "hello", "", org_id="org")
    store.record_turn("s", "b", "hello", "", org_id="other")


@pytest.mark.parametrize("url,addresses", [
    ("http://example.test", ["8.8.8.8"]),
    ("https://example.test:8443", ["8.8.8.8"]),
    ("https://user:pass@example.test", ["8.8.8.8"]),
    ("https://example.test", ["127.0.0.1"]),
    ("https://example.test", ["8.8.8.8", "169.254.169.254"]),
    ("https://example.test", ["::1"]),
])
def test_webhook_rejects_unsafe_targets(url, addresses):
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in addresses]
    with patch("webhook_security.socket.getaddrinfo", return_value=records):
        with pytest.raises(ValueError):
            asyncio.run(resolve_webhook_target(url))


def test_webhook_pins_validated_address_and_tls_name():
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
    captured = []
    def handle(request):
        captured.append(request)
        return httpx.Response(204)
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            return await _deliver_once(client, "https://example.test/hook", b"{}", "sig", "event", "id")
    with patch("webhook_security.socket.getaddrinfo", return_value=records):
        assert asyncio.run(run())[0]
    assert captured[0].url.host == "8.8.8.8"
    assert captured[0].headers["host"] == "example.test"
    assert captured[0].extensions["sni_hostname"] == "example.test"


def test_ledger_receipt_is_verified():
    decision = {"status": "allowed"}
    def handle(request):
        body = json.loads(request.content)
        digest = hashlib.sha256((GENESIS_HASH + "\n" + body["p_payload"]).encode()).hexdigest()
        return httpx.Response(200, json=[{"ledger_sequence": 1, "previous_hash": GENESIS_HASH, "row_hash": digest}])
    original = httpx.AsyncClient
    with patch("audit.httpx.AsyncClient", side_effect=lambda **kw: original(transport=httpx.MockTransport(handle))):
        client = SupabaseAuditClient("https://db.test", "key")
        result = asyncio.run(client.append_authorization(org_id="a", event_id="00000000-0000-0000-0000-000000000001", decision=decision))
    assert result["ledger_sequence"] == 1


def test_ledger_rejects_tampered_receipt():
    original = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=[
        {"ledger_sequence": 1, "previous_hash": GENESIS_HASH, "row_hash": "bad"}]))
    with patch("audit.httpx.AsyncClient", side_effect=lambda **kw: original(transport=transport)):
        with pytest.raises(RuntimeError):
            asyncio.run(SupabaseAuditClient("https://db.test", "key").append_authorization(
                org_id="a", event_id="00000000-0000-0000-0000-000000000001", decision={}))


def test_missing_breaker_fails_closed():
    original = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=[]))
    with patch("audit.httpx.AsyncClient", side_effect=lambda **kw: original(transport=transport)):
        with pytest.raises(RuntimeError):
            asyncio.run(SupabaseAuditClient("https://db.test", "key").get_circuit_breaker_state())


def test_policy_reads_continue_past_first_page():
    original = httpx.AsyncClient
    def handle(request):
        offset = int(request.url.params["offset"])
        return httpx.Response(200, json=([{"policy_id": str(offset)}] if offset < 2 else []))
    with patch("audit.httpx.AsyncClient", side_effect=lambda **kw: original(transport=httpx.MockTransport(handle))):
        policies = asyncio.run(SupabaseAuditClient("https://db.test", "key").list_org_policies("a"))
    assert [p["policy_id"] for p in policies] == ["0", "1"]
