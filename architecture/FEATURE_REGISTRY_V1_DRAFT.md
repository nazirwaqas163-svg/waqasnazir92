# Forensa Feature Registry v1 — Inventory Draft

**Status:** Draft for review. Inventory only; no application code changed.  
**Source baseline:** `34ede49d338b8425b3a27aa86be27d222c8ef1a8`  
**Scope:** Backend modules, 72 FastAPI routes, frontend surfaces, SDK, migrations and existing QA assets.

> This is a source-code inventory, not a claim that every feature is fully functional, secure, tenant-isolated or production-ready. Route access classifications and dependency edges must be verified feature by feature before implementation.

## 1. Repository inventory

| Area | Observed contents | Architectural role |
|---|---|---|
| API / orchestration | `main.py` (3,854 lines; 72 route decorators) | FastAPI routes, request orchestration, auth helpers, middleware, application lifecycle |
| Persistence / audit | `audit.py` | Supabase access, event/audit persistence, agent/session/isolation records, governance registry, evaluations, webhooks and replay persistence |
| Runtime governance | `baseline.py`, `bdi.py`, `policy_engine.py`, `org_policy_engine.py`, `circuit_breaker.py`, `session_store.py`, `refusal.py` | Request assessment, BDI state, policy decisions, session risk, isolation and circuit-breaker decisions |
| Risk / analytics | `drift.py`, `threat_classifier.py`, `swarm.py`, `shadow.py`, `topology.py`, `embeddings.py` | Drift, threat classification, swarm patterns, shadow/trust scores, topology and similarity calculations |
| Forensics / compliance | `legal_hold.py`, `incident_report.py`, `passport.py`, `compliance_report.py` | Legal holds, evidence packages, incident PDFs, agent passports and compliance reporting |
| Evaluation / telemetry | `evaluation_service.py`, `trace_ingestion.py` | Evaluation execution and trace/span normalization |
| Integrations | `webhook_engine.py`, `pulse_sdk.py` | Signed webhook delivery and Python SDK interception/telemetry |
| Synthesis | `synthesis_engine.py` | Background forensic pattern analysis and synthesis reports |
| Frontend | `frontend/index.html`, `topology.html`, `chain-viewer.html`, `signup.html`, `welcome.html` | Dashboard, topology, lineage/chain view and onboarding |
| SDK docs / page | `pulse-sdk/SDK.md`, `pulse-sdk/index.html` | Customer integration documentation and SDK page |
| Database | `migrations/0002` through `0013` | Durable tables, RPCs, indexes and RLS changes |
| QA | 10 root test files, `qa/synthetic_event_soak.py`, test plan and synthetic datasets | Unit, integration-adjacent and synthetic validation assets |
| Operations / documentation | `Procfile`, `requirements.txt`, workflows, README, project status and roadmap | Deployment configuration, dependencies, CI and project documentation |

## 2. Feature register draft

The IDs below are proposed stable identifiers. They are labels for architecture and traceability; they do not yet exist as enforced code-level metadata.

| Feature ID | Domain / classification | Responsibility | Primary code ownership (proposed) |
|---|---|---|---|
| PLT-001 | Platform / Control Plane | Health, dashboard identity and global circuit-breaker controls | `main.py` routes + `circuit_breaker.py` |
| RTM-001 | Runtime / Interception | Chat proxy, agent interception, Pulse feed and runtime BDI observation | `main.py` orchestration + `pulse_feed.py`, `bdi.py`, `baseline.py` |
| RSK-001 | Risk / Behaviour Analytics | Drift, threat classification, trust, shadow scoring, swarm detection and topology | `drift.py`, `threat_classifier.py`, `shadow.py`, `swarm.py`, `topology.py` |
| AGT-001 | Agent / Lifecycle & Isolation | Agent registration, lookup, isolation and release | `audit.py` persistence + `session_store.py`; routes in `main.py` |
| POL-001 | Governance / Policy | Tool policy and organisation-specific policy evaluation/management | `policy_engine.py`, `org_policy_engine.py` |
| REG-001 | Governance / Agent Registry | Versioned agent governance submissions, history and approval review | `audit.py` persistence + route orchestration in `main.py` |
| CMP-001 | Compliance / Regulatory Reporting | Compliance events, export, deadlines and framework-specific reporting | `compliance_report.py` + route orchestration |
| FOR-001 | Forensics / Evidence & Legal Hold | Legal holds, evidence packages, incident reports, passports and ledger integrity | `legal_hold.py`, `incident_report.py`, `passport.py`, `audit.py` |
| OBS-001 | Observability / Telemetry | Trace ingestion/query, AI event queries, alerts and session lineage/tree | `trace_ingestion.py`, `audit.py`, `pulse_feed.py` |
| EVA-001 | Assurance / Evaluation | Evaluation datasets, execution and run history | `evaluation_service.py` + `audit.py` |
| INT-001 | Integration / Webhooks & SDK | Customer SDK, signed webhook registration, delivery and retry | `pulse_sdk.py`, `webhook_engine.py`, `audit.py` |
| ORG-001 | Platform / Tenant Management | Organisation registration, tenant context and organisation administration | `main.py` + `audit.py` |
| SYN-001 | Intelligence / Forensic Synthesis | Background pattern analysis and synthesis reporting | `synthesis_engine.py`, `audit.py` |

**Ownership rule:** `main.py` is the API composition/orchestration layer. It should not become the internal owner of every business capability. Each feature should own its domain logic and expose a documented interface to the API layer and other features.

## 3. API endpoint inventory — 72 routes

### PLT-001 — Platform / Control Plane (5)

| Method | Route | Handler |
|---|---|---|
| GET | `/health` | `health` |
| GET | `/admin/whoami` | `admin_whoami` |
| GET | `/circuit-breaker/status` | `circuit_breaker_status` |
| POST | `/circuit-breaker/open` | `circuit_breaker_open` |
| POST | `/circuit-breaker/close` | `circuit_breaker_close` |

### RTM-001 — Runtime / Interception (7)

| Method | Route | Handler |
|---|---|---|
| GET | `/pulse` | `pulse` |
| POST | `/pulse` | `pulse_tool_call` |
| GET | `/events` | `events` |
| GET | `/pulse/bdi` | `pulse_bdi` |
| POST | `/v1/chat/completions` | `chat_completions` |
| POST | `/intercept` | `intercept` |
| POST | `/pulse/reset` | `reset` |

### RSK-001 — Risk / Behaviour Analytics (13)

| Method | Route | Handler |
|---|---|---|
| GET | `/drift/recent` | `get_recent_drift_scores` |
| GET | `/drift/{session_id}` | `get_drift` |
| GET | `/drift` | `list_drift_sessions` |
| GET | `/trust/score` | `trust_score` |
| GET | `/swarm/detect` | `swarm_detect` |
| GET | `/shadow/score` | `shadow_score` |
| GET | `/topology` | `topology` |
| GET | `/session/lineage/{session_id}` | `session_lineage` |
| GET | `/session/tree/{session_id}` | `session_tree` |
| GET | `/synthesis/report` | `synthesis_report` |
| POST | `/synthesis/run` | `synthesis_run_now` |
| GET | `/ai_events/recent` | `ai_events_recent` |
| GET | `/alerts` | `alerts` |

### CMP-001 — Compliance / Reporting (4)

| Method | Route | Handler |
|---|---|---|
| GET | `/compliance/export` | `compliance_export` |
| GET | `/compliance/events` | `compliance_events` |
| GET | `/compliance/deadlines` | `compliance_deadlines` |
| GET | `/compliance/mgf` | `compliance_mgf` |

### FOR-001 — Forensics / Evidence & Replay (15)

| Method | Route | Handler |
|---|---|---|
| GET | `/ledger/integrity` | `ledger_integrity` |
| GET | `/ledger/integrity/ai_events` | `ledger_integrity_ai_events` |
| GET | `/legal-hold/{hold_id}/evidence-package` | `get_evidence_package` |
| POST | `/legal-hold/{hold_id}/evidence-package/send` | `send_evidence_package` |
| GET | `/legal-hold` | `list_holds` |
| GET | `/legal-hold/{hold_id}` | `get_hold` |
| POST | `/legal-hold` | `create_hold` |
| POST | `/legal-hold/{hold_id}/release` | `release_hold` |
| GET | `/agents/{agent_id}/passport` | `agent_passport` |
| GET | `/legal-hold/{hold_id}/view-link` | `get_viewer_link` |
| GET | `/legal-hold/{hold_id}/view` | `view_incident_report` |
| POST | `/replay/flag` | `flag_session_for_replay_endpoint` |
| GET | `/replay` | `list_replay_sessions` |
| GET | `/replay/{session_id}` | `get_session_replay` |
| POST | `/replay/{session_id}/mark-reviewed` | `mark_replay_session_reviewed` |

### AGT-001 — Agent / Lifecycle & Isolation (6)

| Method | Route | Handler |
|---|---|---|
| POST | `/agents/register` | `register_agent` |
| GET | `/agents` | `list_agents` |
| GET | `/agents/isolated` | `list_isolated_agents` |
| GET | `/agents/{agent_id}` | `get_agent` |
| POST | `/agents/{agent_id}/isolate` | `isolate_agent` |
| POST | `/agents/{agent_id}/release` | `release_agent` |

### POL-001 — Governance / Organisation Policies (3)

| Method | Route | Handler |
|---|---|---|
| POST | `/org/policies` | `create_org_policy` |
| GET | `/org/policies` | `list_org_policies` |
| DELETE | `/org/policies/{policy_id}` | `delete_org_policy` |

### INT-001 — Integrations / Webhooks (4)

| Method | Route | Handler |
|---|---|---|
| POST | `/webhooks` | `register_webhook` |
| GET | `/webhooks` | `list_webhooks` |
| GET | `/webhooks/deliveries` | `list_webhook_deliveries` |
| DELETE | `/webhooks/{webhook_id}` | `delete_webhook` |

### ORG-001 — Tenant / Organisation Management (3)

| Method | Route | Handler |
|---|---|---|
| POST | `/orgs/register` | `register_org` |
| GET | `/org/context` | `org_context` |
| GET | `/orgs` | `list_orgs` |

### REG-001 — Governance / Agent Registry (4)

| Method | Route | Handler |
|---|---|---|
| POST | `/v1/registry/agents` | `submit_agent_governance_version` |
| GET | `/v1/registry/agents` | `list_agent_governance_versions` |
| GET | `/v1/registry/agents/{agent_id}/{agent_version}/history` | `get_agent_governance_history` |
| POST | `/admin/registry/{agent_id}/{agent_version}/review` | `review_agent_governance_version` |

### EVA-001 — Assurance / Evaluation (4)

| Method | Route | Handler |
|---|---|---|
| POST | `/v1/evaluations/datasets` | `create_evaluation_dataset` |
| GET | `/v1/evaluations/datasets` | `list_evaluation_datasets` |
| POST | `/v1/evaluations/run` | `run_evaluation` |
| GET | `/v1/evaluations/runs` | `list_evaluation_runs` |

### OBS-001 — Observability / Traces (3)

| Method | Route | Handler |
|---|---|---|
| POST | `/v1/traces` | `ingest_trace_spans` |
| GET | `/v1/traces` | `list_recent_traces` |
| GET | `/v1/traces/{trace_id}` | `get_trace` |

### RTM-001 / Agent Gateway (1)

| Method | Route | Handler |
|---|---|---|
| POST | `/agt/bridge` | `agt_bridge` |

**Count check:** 5 + 7 + 13 + 4 + 15 + 6 + 3 + 4 + 3 + 4 + 4 + 3 + 1 = **72 route decorators**. This is the pinned source route count, not a count of independently validated features.

## 4. Current access model observed in source

The source currently defines dashboard principal roles: `viewer`, `operator` and `admin`.

| Access mechanism | Current observed meaning |
|---|---|
| `require_dashboard_access` | Any configured named dashboard principal |
| `require_operator` | Operator or admin |
| `require_admin` | Admin only |
| `X-API-Key` / `get_org_id_for_request` | Resolves customer organisation identity for tenant API operations |
| HTTP middleware | Applies dashboard-key protection to configured exact paths and path prefixes |
| Viewer token | Special expiring read-only access for the incident report view |

Important: authentication, role permission and tenant data scope are three different checks. A valid dashboard key does not, by itself, prove that a request is scoped to the principal's organisation.

The current source does not yet present one declarative access policy for all 72 routes. The next audit pass must record, per route:
- authentication mechanism;
- minimum role / permitted action;
- authoritative tenant source;
- whether the database query enforces tenant scope;
- whether the route is read-only or state-changing.

Do not assume the proposed role matrix below is already enforced.

## 5. Proposed canonical role model (for review)

| Role | Intended authority |
|---|---|
| Viewer | Read permitted dashboards, events and reports within own organisation |
| Operator | Viewer rights plus approved operational actions such as isolate/release, manual replay flagging and incident workflow actions |
| Admin | Operator rights plus organisation policy, webhook, registry-review and access configuration within authorised scope |
| System | Internal service identity for background jobs and service-to-service actions; not a human dashboard role |
| Tenant SDK / Agent | Narrow machine identity; submit intercept/trace/registry data only for its authenticated organisation and assigned agent permissions |

The role model must be capability-based, tenant-bound and deny-by-default. Admin must not automatically mean cross-tenant superuser. Platform-wide support access, if required, should be a separate explicitly audited role rather than silently broadening customer admin.

## 6. Required feature contract

Every registry entry should eventually include:

1. **Identity:** feature ID, name, version, domain label and lifecycle status.
2. **Ownership:** one owning module/service and one accountable interface.
3. **Routes:** endpoint IDs, HTTP method, path, request/response schema and route owner.
4. **Authorisation:** accepted identity type, minimum role, permitted actions and policy reference.
5. **Tenant boundary:** source of `org_id`, scope rules, data ownership and isolation tests.
6. **Dependencies:** allowed upstream services/features, required inputs and failure behaviour.
7. **Events:** published/consumed event names, schema version and idempotency expectations.
8. **Persistence:** tables/RPCs, retention, durability and source-of-truth designation.
9. **Observability:** logs, metrics, correlation IDs and audit evidence.
10. **Validation:** unit, contract, integration, tenant-isolation and end-to-end test IDs.

## 7. Integration rules to prevent feature conflicts

- Every endpoint has exactly one owning feature. A route may orchestrate multiple features but does not own their internal business logic.
- Features call other features through documented service interfaces or versioned event contracts.
- A feature must not directly mutate another feature's private in-memory state.
- Avoid circular imports and circular runtime dependencies.
- Shared request context should carry verified `org_id`, actor identity, role, request ID and trace ID.
- Tenant scope must be derived from trusted identity, not accepted as an unchecked caller-supplied selector.
- Each event must have a defined producer, consumer, schema and retry/idempotency behaviour.
- Each feature must have isolated tests and contract tests for its declared dependencies.
- No feature may silently change another feature's policy, thresholds or state.
- Production migrations, refactors and deployment remain separately reviewed and approved.

## 8. Initial architecture review flags (not all are confirmed defects)

1. **Large central router:** `main.py` contains route definitions, auth helpers, business orchestration and a substantial amount of domain logic. Feature ownership is not cleanly separated.
2. **Shared process state:** the application creates global instances such as the Pulse feed, BDI state and circuit breaker; other modules also expose singleton engines/managers. Each stateful object needs an explicit tenant key or an explicitly documented platform-global scope.
3. **Persistence concentration:** `audit.py` is used by many unrelated capabilities. It should be classified as a shared persistence adapter, not treated as the owner of every feature.
4. **Mixed access patterns:** some routes use FastAPI dependencies, some rely on middleware, and tenant APIs resolve organisation keys inside handlers. These need one auditable route-access matrix.
5. **Direct cross-module orchestration:** `main.py` imports many domain modules directly. The call graph and state ownership need mapping before any refactor.
6. **SDK execution semantics:** `PulseGuard.watch()` currently calls interception after the wrapped function returns. It is post-execution telemetry/governance review, not a pre-execution prevention hook. Keep that distinction explicit in the registry.
7. **Dashboard/API contract:** the frontend calls multiple feature groups from a single dashboard. Each call must map to the owning feature and use the correct identity, role and tenant context.

These are review items. Their impact and remediation must be established through focused source and runtime tests before changing code.

## 9. Recommended next audit sequence

1. Confirm each feature's actual responsibility and ownership against its source.
2. Build a route-by-route access matrix: identity, role, tenant scope, read/write and evidence.
3. Build the dependency graph: imports, direct function calls, shared state and event flows.
4. Map frontend and SDK calls to endpoint owners and API contracts.
5. Map database tables/RPCs and migrations to feature owners and tenant keys.
6. Map every feature to existing tests; mark gaps as `NOT TESTED`, not PASS.
7. Present the registry and conflict report for review.
8. Only after review, propose small code changes and regression tests. No merge or deployment is implied by this document.

## 10. Evidence boundary

This inventory was derived from the repository tree and source files at the pinned baseline commit listed above. It is not a live Render/Supabase audit and does not establish runtime behaviour. Later branches and pull requests are outside this baseline unless explicitly compared.
