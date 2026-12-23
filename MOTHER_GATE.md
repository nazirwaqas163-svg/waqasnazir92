# Protected actions

The authorization endpoint checks a signed agent credential, approved version, exact tool scope, shared breaker, tenant isolation and organization policies. It records the decision before returning approval. External tools must use the SDK wrapper or call the endpoint before execution. Direct calls outside the integration remain outside its control.

## Configuration

1. Apply existing migrations through 0012, including 0003, 0005 and 0006. Verify the service role can read and write the required tables.
2. Set `PULSE_AGENT_TOKEN_SECRET` to a randomly generated secret of at least 32 bytes. Keep it in the server environment. Rotating it invalidates issued tokens.
3. Set `PULSE_DURABLE_ISOLATION_ENABLED=true` and `PULSE_DURABLE_CIRCUIT_BREAKER_ENABLED=true`. Set `PULSE_SHADOW_MODE=false`.
4. Register and approve an agent version with exact scope entries such as `READ:records` and `QUERY:model.chat`.
5. An administrator issues a short-lived token via `POST /admin/agent-tokens` with `org_id`, `agent_id`, `agent_version` and optional `ttl_seconds`. Distribute it securely with the organization API key.

## SDK

```python
import os
from pulse_sdk import PulseGuard

guard = PulseGuard(os.environ["PULSE_URL"], "my-agent",
                   api_key=os.environ["PULSE_ORG_API_KEY"],
                   agent_version="v1", agent_token=os.environ["PULSE_AGENT_TOKEN"])

@guard.authorized("READ", tool_name="records")
def read_records(query: str):
    return fetch_records(query)
```

Arguments must be JSON-compatible. The wrapper supports synchronous and asynchronous functions and always denies on authorization failure, even with `fail_open=True`. The existing `watch` decorator remains post-execution monitoring.

## Chat migration

The chat proxy now requires `X-API-Key`, `X-Agent-Id`, `X-Agent-Version` and `X-Agent-Token`. Its approved scope must include `QUERY:model.chat`. Requests without these settings are denied. Configure and test a staging deployment before enabling this release in production.

## Limits

Organization policies evaluate the proposed input before execution. Output policies still require post-execution inspection. The gate cannot prevent an application from bypassing the SDK or executing an external tool independently. Enforce the integration at the tool service or network boundary. The credential is a bearer token, so protect it and use short lifetimes. The legacy dashboard and other monitoring endpoints retain global access for unscoped administrators.
