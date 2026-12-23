"""Short-lived, signed credentials for a specific organization and agent version."""
import base64
import hashlib
import hmac
import json
import time
import uuid


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_token(secret: str, *, org_id: str, agent_id: str, agent_version: str, ttl: int) -> str:
    if len(secret.encode()) < 32:
        raise RuntimeError("Agent token secret must contain at least 32 bytes")
    claims = {"org_id": org_id, "agent_id": agent_id, "agent_version": agent_version,
              "exp": int(time.time()) + ttl, "jti": str(uuid.uuid4())}
    body = _encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signature = _encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    return body + "." + signature


def verify_token(secret: str, token: str, *, org_id: str, agent_id: str, agent_version: str) -> bool:
    if len(secret.encode()) < 32 or len(token) > 4096:
        return False
    try:
        body, signature = token.split(".")
        expected = _encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return False
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return (isinstance(claims.get("exp"), int) and claims["exp"] > time.time()
                and claims.get("org_id") == org_id and claims.get("agent_id") == agent_id
                and claims.get("agent_version") == agent_version)
    except (ValueError, TypeError, UnicodeError, AttributeError):
        return False
