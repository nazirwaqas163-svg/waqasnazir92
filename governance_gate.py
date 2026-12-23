"""Pre-execution authorization for integrated tools."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from policy_engine import evaluate_tool_call
from org_policy_engine import check_policy


def canonical_arguments(arguments: dict[str, Any]) -> str:
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def arguments_digest(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_arguments(arguments).encode("utf-8")).hexdigest()


async def decide(*, org_id: str, agent_id: str, agent_version: str, operation: str,
                 tool_name: str, arguments: dict[str, Any], storage: Any) -> tuple[int, str]:
    """Return an HTTP status and reason. Storage failures propagate to the caller."""
    operation = operation.strip().upper()
    policy = evaluate_tool_call(operation)
    if not policy.allowed:
        return 403, policy.reason
    breaker = await storage.get_circuit_breaker_state()
    if breaker.get("state") != "closed":
        return 423, "Global circuit breaker is open"
    isolation = await storage.get_agent_isolation(org_id=org_id, agent_id=agent_id)
    if isolation and isolation.get("released_at") is None:
        return 423, "Agent is isolated"
    version = await storage.get_agent_governance_version(
        org_id=org_id, agent_id=agent_id, agent_version=agent_version
    )
    if not version or version.get("approval_status") != "approved":
        return 403, "Agent version is not approved"
    if f"{operation}:{tool_name}" not in (version.get("scope") or []):
        return 403, "Tool operation is outside the approved scope"
    policies = await storage.list_org_policies(org_id=org_id)
    for policy in policies:
        violation = check_policy(canonical_arguments(arguments), "", policy)
        if violation and violation.get("action") == "block":
            return 403, "Organization policy blocked the action"
    return 200, "Authorized"
