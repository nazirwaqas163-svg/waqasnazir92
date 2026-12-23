import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import HTTPException

import main
from pulse_sdk import PulseGuard, PulseCircuitTrippedException


def test_blocking_org_policy_is_enforced(monkeypatch):
    monkeypatch.setattr(main, "SHADOW_MODE", False)
    monkeypatch.setattr(main, "PULSE_AGENT_APPROVAL_GATE_ENABLED", False)
    monkeypatch.setattr(main, "get_org_id_for_request", AsyncMock(return_value="org-a"))
    monkeypatch.setattr(main, "_get_agent_isolation", AsyncMock(return_value=None))
    monkeypatch.setattr(main, "_record_agent_session_turn", AsyncMock(return_value=(0.0, 1)))
    monkeypatch.setattr(main.drift_engine, "record_turn", lambda **kw: {
        "status": "stable", "score": 0.0, "turns_analyzed": 1, "components": {}
    })
    monkeypatch.setattr(main, "_is_agent_registered", AsyncMock(return_value=True))
    monkeypatch.setattr(main, "_active_sessions_for_agent", AsyncMock(return_value=[]))
    monkeypatch.setattr(main.supabase_audit_client, "get_session_turns", AsyncMock(return_value=[]))
    monkeypatch.setattr(main, "evaluate_org_policies", AsyncMock(return_value=[
        {"action": "block", "policy_id": "p1"}
    ]))
    log = AsyncMock()
    monkeypatch.setattr(main, "_insert_intercept_logs", log)
    payload = main.InterceptRequest(agent_id="a", input_text="x", output_text="y")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(main.intercept(payload, None))
    assert exc.value.status_code == 403
    assert log.await_args.kwargs["policy_result"] == "blocked"


@pytest.mark.parametrize("method", ["intercept", "intercept_raw"])
def test_sdk_does_not_fail_open_on_authorization_denial(method):
    guard = PulseGuard("https://example.test", "a", fail_open=True)
    guard._client.close()
    guard._client = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(403, json={"detail": "denied"})
    ))
    try:
        with pytest.raises(httpx.HTTPStatusError):
            getattr(guard, method)("input", "output")
    finally:
        guard.close()


def test_sdk_rejects_malformed_success_response():
    guard = PulseGuard("https://example.test", "a")
    guard._client.close()
    guard._client = httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, text="not json")
    ))
    try:
        with pytest.raises(ValueError):
            guard.intercept("input", "output")
    finally:
        guard.close()

def test_viewer_requires_configured_secret(monkeypatch):
    monkeypatch.setattr(main, "VIEWER_SECRET", "")
    with pytest.raises(HTTPException) as exc:
        main._generate_viewer_token("hold")
    assert exc.value.status_code == 503
    assert not main._verify_viewer_token("hold", "anything")


def test_policy_storage_unavailable_fails_closed():
    from audit import SupabaseAuditClient
    client = SupabaseAuditClient("", "")
    with pytest.raises(RuntimeError):
        asyncio.run(client.list_org_policies("org-a"))

@pytest.mark.parametrize("evaluator,expected", [("contains", ""), ("contains_any", ["", "  "])])
def test_empty_expectations_cannot_pass_release_gate(evaluator, expected):
    from evaluation_service import evaluate_case
    result = evaluate_case({"case_id": "a", "evaluator": evaluator,
                            "candidate_output": "anything", "expected": expected})
    assert not result["passed"]
