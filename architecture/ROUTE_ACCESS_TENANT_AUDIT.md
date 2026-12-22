# Forensa route access and tenant-boundary audit

**Status:** Source audit findings for review; no code changes made.  
**Source baseline:** `34ede49d338b8425b3a27aa86be27d222c8ef1a8`  
**Routes inspected:** 72 FastAPI route decorators in `main.py`.  
**Purpose:** Establish which identity is required, which role is enforced, and whether tenant scope is actually applied to the data operation.

## 1. Executive result

- **72 routes** were identified.
- **45 routes** are covered by the HTTP middleware requiring a configured dashboard key.
- Other routes use a tenant API key, a role dependency, a time-limited viewer token, or have no handler/middleware authentication.
- Dashboard authentication is not the same as tenant authorisation. The middleware checks that a dashboard principal exists; it does not automatically pass that principal's `org_id` into the route's database queries.
- Some tenant-aware API families are implemented with organisation-scoped queries. Other dashboard and operational features still use global or unscoped state.

This is a source-level audit, not a live penetration test. No data was accessed from the production Supabase project.

## 2. Route access inventory

The dashboard middleware accepts any configured dashboard role (`viewer`, `operator`, or `admin`) unless a route also declares a stricter dependency. The middleware-protected route families include exact paths plus `/agents/*`, `/replay/*`, most `/legal-hold/*`, `/drift/{session_id}`, and session lineage/tree paths.

| Method | Route | Handler | Authentication / role observed |
|---|---|---|---|
| `GET` | `/health` | `health` | None found |
| `GET` | `/admin/whoami` | `admin_whoami` | Dashboard key |
| `GET` | `/circuit-breaker/status` | `circuit_breaker_status` | Dashboard key |
| `POST` | `/circuit-breaker/open` | `circuit_breaker_open` | Operator+ |
| `POST` | `/circuit-breaker/close` | `circuit_breaker_close` | Operator+ |
| `GET` | `/pulse` | `pulse` | Dashboard key |
| `POST` | `/pulse` | `pulse_tool_call` | Dashboard key + Operator+ |
| `GET` | `/events` | `events` | Dashboard key |
| `GET` | `/pulse/bdi` | `pulse_bdi` | Dashboard key |
| `POST` | `/v1/chat/completions` | `chat_completions` | Tenant API key |
| `POST` | `/intercept` | `intercept` | Tenant API key |
| `POST` | `/pulse/reset` | `reset` | Dashboard key + Operator+ |
| `GET` | `/drift/recent` | `get_recent_drift_scores` | Dashboard key |
| `GET` | `/drift/{session_id}` | `get_drift` | Dashboard key |
| `GET` | `/drift` | `list_drift_sessions` | Dashboard key |
| `GET` | `/synthesis/report` | `synthesis_report` | Dashboard key |
| `POST` | `/synthesis/run` | `synthesis_run_now` | Dashboard key + Operator+ |
| `GET` | `/compliance/export` | `compliance_export` | Dashboard key |
| `GET` | `/compliance/events` | `compliance_events` | Dashboard key |
| `GET` | `/compliance/deadlines` | `compliance_deadlines` | Dashboard key |
| `GET` | `/compliance/mgf` | `compliance_mgf` | Dashboard key |
| `GET` | `/session/lineage/{session_id}` | `session_lineage` | Dashboard key |
| `GET` | `/trust/score` | `trust_score` | Dashboard key |
| `POST` | `/agt/bridge` | `agt_bridge` | Dashboard key |
| `GET` | `/ledger/integrity` | `ledger_integrity` | Dashboard key |
| `POST` | `/agents/register` | `register_agent` | Dashboard key + Admin |
| `GET` | `/agents` | `list_agents` | Dashboard key |
| `GET` | `/agents/isolated` | `list_isolated_agents` | Dashboard key |
| `GET` | `/agents/{agent_id}` | `get_agent` | Dashboard key |
| `POST` | `/org/policies` | `create_org_policy` | Admin |
| `GET` | `/org/policies` | `list_org_policies` | Admin |
| `DELETE` | `/org/policies/{policy_id}` | `delete_org_policy` | Admin |
| `POST` | `/webhooks` | `register_webhook` | Admin |
| `GET` | `/webhooks` | `list_webhooks` | Admin |
| `GET` | `/webhooks/deliveries` | `list_webhook_deliveries` | Admin |
| `DELETE` | `/webhooks/{webhook_id}` | `delete_webhook` | Admin |
| `POST` | `/agents/{agent_id}/isolate` | `isolate_agent` | Dashboard key + Operator+ |
| `POST` | `/agents/{agent_id}/release` | `release_agent` | Dashboard key + Operator+ |
| `GET` | `/legal-hold/{hold_id}/evidence-package` | `get_evidence_package` | Dashboard key |
| `POST` | `/legal-hold/{hold_id}/evidence-package/send` | `send_evidence_package` | Dashboard key + Operator+ |
| `GET` | `/swarm/detect` | `swarm_detect` | Dashboard key |
| `GET` | `/shadow/score` | `shadow_score` | Dashboard key |
| `GET` | `/topology` | `topology` | Dashboard key |
| `GET` | `/ai_events/recent` | `ai_events_recent` | Tenant API key |
| `POST` | `/v1/registry/agents` | `submit_agent_governance_version` | Tenant API key |
| `GET` | `/v1/registry/agents` | `list_agent_governance_versions` | Tenant API key |
| `GET` | `/v1/registry/agents/{agent_id}/{agent_version}/history` | `get_agent_governance_history` | Tenant API key |
| `POST` | `/admin/registry/{agent_id}/{agent_version}/review` | `review_agent_governance_version` | Admin |
| `POST` | `/v1/evaluations/datasets` | `create_evaluation_dataset` | Tenant API key |
| `GET` | `/v1/evaluations/datasets` | `list_evaluation_datasets` | Tenant API key |
| `POST` | `/v1/evaluations/run` | `run_evaluation` | Tenant API key |
| `GET` | `/v1/evaluations/runs` | `list_evaluation_runs` | Tenant API key |
| `POST` | `/v1/traces` | `ingest_trace_spans` | Tenant API key |
| `GET` | `/v1/traces` | `list_recent_traces` | Tenant API key |
| `GET` | `/v1/traces/{trace_id}` | `get_trace` | Tenant API key |
| `GET` | `/alerts` | `alerts` | Dashboard key |
| `GET` | `/legal-hold` | `list_holds` | Dashboard key |
| `GET` | `/legal-hold/{hold_id}` | `get_hold` | Dashboard key |
| `POST` | `/legal-hold` | `create_hold` | Dashboard key + Operator+ |
| `POST` | `/legal-hold/{hold_id}/release` | `release_hold` | Dashboard key + Operator+ |
| `GET` | `/session/tree/{session_id}` | `session_tree` | Dashboard key |
| `GET` | `/ledger/integrity/ai_events` | `ledger_integrity_ai_events` | Dashboard key |
| `GET` | `/agents/{agent_id}/passport` | `agent_passport` | Dashboard key |
| `GET` | `/legal-hold/{hold_id}/view-link` | `get_viewer_link` | Dashboard key |
| `GET` | `/legal-hold/{hold_id}/view` | `view_incident_report` | Viewer token |
| `POST` | `/orgs/register` | `register_org` | None found |
| `GET` | `/org/context` | `org_context` | Tenant API key |
| `GET` | `/orgs` | `list_orgs` | Dashboard key + Admin |
| `POST` | `/replay/flag` | `flag_session_for_replay_endpoint` | Dashboard key + Operator+ + Tenant API key |
| `GET` | `/replay` | `list_replay_sessions` | Dashboard key + Tenant API key |
| `GET` | `/replay/{session_id}` | `get_session_replay` | Dashboard key + Tenant API key |
| `POST` | `/replay/{session_id}/mark-reviewed` | `mark_replay_session_reviewed` | Dashboard key + Operator+ + Tenant API key |

**Interpretation:** “Dashboard key” means the middleware's `require_dashboard_access`, not automatic tenant filtering. “Operator+” and “Admin” are additional route dependencies. The public incident viewer is separately authenticated by an expiring viewer token.

## 3. Confirmed tenant-boundary findings

### F-01 — Agent isolation listing can omit tenant scope
**Severity: High**

- `GET /agents/isolated` accepts optional `org_id` and passes it directly to `_list_agent_isolations`.
- The dashboard principal is not injected into the handler.
- The persistence method `list_agent_isolations()` only adds an `org_id` database filter when one is supplied.
- If omitted, the query lists isolation records across organisations.
- The in-memory fallback behaves similarly: no `org_id` means no organisation filter.

**Required correction:** derive organisation scope from the authenticated principal; allow cross-tenant listing only to an explicitly defined platform-level role. Reject caller-supplied conflicting tenant IDs.

### F-02 — Agent isolate/release trusts caller-supplied organisation
**Severity: High**

- `POST /agents/{agent_id}/isolate` and `POST /agents/{agent_id}/release` require `require_operator`.
- Both pass `payload.org_id` to the isolation service.
- Neither compares that value with the authenticated operator principal's `org_id`.
- The isolation store and database methods are correctly keyed by `(org_id, agent_id)`; the defect is at the route authorisation boundary.

**Required correction:** enforce principal-to-tenant equality before calling the isolation service. A platform operator role, if required, must be explicit and audited.

### F-03 — Organisation policies and webhooks accept arbitrary tenant selectors
**Severity: High**

- `/org/policies` routes require `require_admin`, but accept `org_id` from the body or query string and do not compare it with the admin principal.
- `/webhooks` routes also require `require_admin` and use caller-supplied `org_id` for create/list/delete/delivery queries without a principal-to-tenant comparison.
- The database methods apply the supplied `org_id` filter correctly. The route does not establish that the caller is entitled to select that organisation.
- The registry review handler already contains a principal `org_id` mismatch check, showing a pattern that can be applied consistently.

**Required correction:** resolve tenant from the authenticated admin principal; reject mismatches. Keep unscoped platform administration separate.

### F-04 — Legal holds are not tenant-scoped in the current manager or persistence methods
**Severity: High**

- `LegalHoldManager` stores holds in a single in-process dictionary keyed only by hold ID.
- Create, get, list, release and deduplication do not include `org_id`.
- The API list/get/create/release handlers do not establish a tenant identity.
- `audit.py` inserts legal-hold rows without the `org_id` field, lists rows without an organisation filter, and releases by hold ID only.
- The repository's query-hardening migration adds an index on `legal_holds.org_id`, but that does not itself enforce tenant scope.

**Required correction:** make `org_id` mandatory through the legal-hold model, manager, persistence interface and every route. Scope deduplication by tenant and hold identity. Check tenant ownership before evidence-package retrieval, viewer-link creation and release.

### F-05 — Session lineage query has no organisation filter
**Severity: High**

- `GET /session/lineage/{session_id}` is dashboard-key protected.
- It calls `get_session_events(session_id=...)`.
- The persistence query filters only by `session_id`; it does not include `org_id`.
- A dashboard principal scoped to one organisation is not checked against the session's organisation.

**Required correction:** require verified tenant context and query by both `org_id` and `session_id`.

### F-06 — Agent registry persistence and routes are not tenant-scoped
**Severity: High**

- `register_agent()`, `get_agent()` and `list_agents()` query/write `agent_registry` using agent ID or no filter; they do not pass an organisation ID.
- The route handlers do not derive tenant identity from the dashboard principal.
- Migration `0013_supabase_query_hardening.sql` creates an index on `agent_registry.org_id`, but the current Python methods do not use that column as a query boundary.
- `/agents`, `/agents/{agent_id}`, `/agents/register` and `/topology` therefore operate on the shared registry view.

**Required correction:** decide whether agent IDs are globally unique platform objects or tenant-owned objects. If tenant-owned, include `org_id` in registration, uniqueness constraints, cache keys, lookup/list queries, and topology construction. Do not mix the two models.

### F-07 — Replay endpoints do use tenant filters, but dashboard and tenant identities are not bound together
**Severity: Medium / design gap**

- Replay handlers obtain `org_id` from the tenant API key and pass it into replay-session and event queries.
- The database queries include `org_id` filters.
- The replay route family is also protected by dashboard-key middleware; write operations additionally require operator role.
- However, the route does not compare the dashboard principal's optional `org_id` with the organisation resolved from the separate tenant API key.

**Required correction:** if dashboard keys are organisation-scoped, require the dashboard principal's organisation to match the tenant API key. Permit cross-tenant replay only for a separately defined platform-level principal.

### F-08 — Dashboard analytics and operational feeds use global or default-demo data
**Severity: High for tenant correctness; exposure depends on deployment role configuration**

Confirmed source behaviour:
- `/pulse`, `/events`, `/alerts` and `/pulse/bdi` read global in-process objects.
- `PulseFeed` has one process-wide deque and no tenant key.
- `/alerts` combines that shared feed with the global legal-hold manager.
- `/compliance/export` and `/compliance/events` read a process-wide `ComplianceEventStore`; recorded compliance events do not include `org_id`.
- `/drift`, `/drift/{session_id}` and drift analytics read a process-wide drift engine keyed by `session_id`.
- `/drift/recent`, `/topology` and `/session/tree/{session_id}` call `get_recent_events()` without an organisation. That persistence method defaults to rows where `org_id` is null or `demo-org`; it does not automatically select the authenticated dashboard principal's tenant.
- `/session/tree/{session_id}` therefore does not provide a tenant-specific customer session tree.

**Required correction:** add tenant identity to feed, compliance, drift and analytics state; pass verified `org_id` through all queries. If an endpoint is intentionally platform-wide, label it as such and restrict it to a platform-level role.

### F-09 — Chat proxy validates tenant key but uses shared BDI state
**Severity: Medium / design gap**

- `POST /v1/chat/completions` resolves the caller's organisation API key.
- The route then records BDI observations through a process-wide `bdi_state` object.
- The BDI state is not keyed by organisation or session in the current source.
- This means one organisation's conversation history can influence the BDI state observed for another organisation in the same process.

**Required correction:** use tenant/session-keyed BDI state and make the circuit-breaker input use the correctly calculated, tenant-isolated score. Preserve the original source finding that the current request sequence gates before the actual BDI score is calculated.

### F-10 — Drift and calibration caches have incomplete tenant identity
**Severity: Medium / design gap**

- `DriftEngine` stores state by `session_id` only.
- `_agent_calibration_history` and `_agent_cache` are keyed by `agent_id` only.
- The `SessionStore` itself uses `(org_id, session_id)` for session state and `(org_id, agent_id)` for isolation; this is a better pattern, but it is not applied consistently to the other stateful components.

**Required correction:** use composite tenant keys for tenant-owned state. Decide explicitly whether agent identifiers are global or tenant-local before changing cache keys.

### F-11 — Global circuit breaker and reset have organisation-wide impact
**Severity: High impact; scope decision required**

- `circuit_breaker` is one process-wide singleton; the durable database table uses a singleton state record.
- Manual open/close routes require operator role but do not bind that operator to an organisation.
- `POST /pulse/reset` requires operator role and clears the shared feed, BDI state, session store, circuit breaker, drift engine, legal-hold manager and agent cache.
- This is a global destructive operation, not a tenant-scoped reset.

**Required correction:** decide whether this is a platform emergency stop or a per-tenant control. If platform-wide, restrict it to a distinct platform operator/admin role, require strong confirmation and audit the actor/reason. If per-tenant, partition breaker and reset state by `org_id`. Remove legal-hold deletion from any ordinary operational reset.

### F-12 — Several read-only forensic routes are ID-protected, not tenant-protected
**Severity: High**

- Evidence-package retrieval and viewer-link creation use a hold ID but do not verify that the authenticated dashboard principal owns the hold.
- The public incident viewer checks an expiring viewer token bound to the hold ID, which is a separate access path; the token does not repair the tenant-scope gaps in the dashboard routes.
- Ledger-integrity endpoints query the audit ledger without an organisation filter.

**Required correction:** scope evidence-package and ledger queries by tenant where the records are tenant-owned. Verify hold ownership before generating a viewer token. Keep the public viewer limited to the specific token-authorised report.

## 4. Tenant-aware areas that are already better structured

These source paths derive `org_id` from a verified tenant API key and pass it into tenant-filtered persistence operations:
- `/ai_events/recent`
- `/v1/registry/agents` and its history route
- `/v1/evaluations/*`
- `/v1/traces/*`
- `/replay/*` (with the dashboard-principal binding gap described in F-07)
- `/intercept` session/isolation operations

Database migrations also use organisation-aware keys for:
- `agent_isolations`: primary key `(org_id, agent_id)`
- `agent_sessions`: primary key `(org_id, session_id)`
- `agent_traces`: primary key `(org_id, trace_id, span_id)`
- evaluation datasets/runs and agent governance versions/events: organisation-scoped keys and foreign keys.

This is evidence of an existing tenant-aware design pattern that should be reused rather than replaced.

## 5. Role model gaps

Current dashboard roles are `viewer`, `operator` and `admin`. The middleware generally checks only that a configured dashboard principal exists. Route-specific dependencies add operator/admin restrictions to selected actions.

The current design does not consistently distinguish:
- customer tenant admin;
- platform admin/support;
- system/service identity;
- tenant SDK/agent identity.

A customer `admin` should not automatically receive platform-wide access. A platform-wide role should be explicit, separately configured and auditable.

## 6. Recommended correction order

1. **Contain global destructive authority:** review `/pulse/reset` and global circuit-breaker controls.
2. **Close direct tenant selector gaps:** isolation list/isolate/release, organisation policies and webhooks.
3. **Tenant-scope legal holds and evidence retrieval.**
4. **Tenant-scope agent registry and its caches.**
5. **Tenant-scope session lineage, drift, feed, compliance and analytics.**
6. **Bind dashboard principal and tenant API identity on replay routes.**
7. Add route contract tests for viewer/operator/admin and Org A/Org B access; test both in-memory and durable modes.

Do not perform a broad refactor. Fix one domain at a time, add regression tests, and re-run FEI. Keep all proposed changes on a review branch until approved.

## 7. Evidence boundary and caveats

- Findings are based on the pinned source commit named at the top, including `main.py`, `audit.py`, `legal_hold.py`, `pulse_feed.py`, `drift.py`, `session_store.py`, `compliance_report.py` and migrations `0002`–`0013`.
- The 72-route inventory is derived from route decorators and the middleware path rules in `main.py`.
- RLS is enabled on several tables and grants are restricted to `service_role`; the application then uses its service credential. RLS alone does not supply application-level tenant checks when all queries run through that service role.
- This is not a live runtime penetration test, a review of deployed Supabase policies, or a verification of Render environment configuration.
- Severity is an engineering prioritisation based on source behaviour. Runtime exploitability and deployment-specific exposure still require controlled tests.
