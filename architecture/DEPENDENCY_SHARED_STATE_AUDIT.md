# Forensa dependency and shared-state audit

**Status:** Source audit draft for review; no application code changed.
**Source baseline:** 34ede49d338b8425b3a27aa86be27d222c8ef1a8
**Scope:** Python module imports, direct module calls, singleton state, runtime orchestration and background processing.

## 1. Executive findings

1. main.py is the central composition layer. It imports and coordinates nearly every backend capability and contains 72 route handlers.
2. No obvious circular import was found in the inspected backend module import graph. The direct internal links are limited and mostly one-way.
3. The principal coupling risk is shared mutable state, not circular imports: global feed, BDI, circuit breaker, compliance store, legal-hold manager, drift engine, local audit logger and caches.
4. Tenant scoping is inconsistent across those state holders. SessionStore uses composite (org_id, session_id) and (org_id, agent_id) keys; DriftEngine, BDIState, PulseFeed, ComplianceEventStore and LegalHoldManager do not.
5. The circuit breaker combines a process-wide open/closed state with per-agent cooldown and per-session counters, but those keys omit organisation identity. This mixes global emergency behaviour with tenant-specific tracking.
6. The reset route fans out across multiple unrelated modules and clears their state in one operation. It is a cross-feature dependency with destructive side effects.
7. Synthesis runs in a daemon background thread and reads the local audit logger. It is a separate execution path that needs explicit lifecycle, state-source and multi-worker rules.

## 2. Module dependency graph

### Application composition

main.py imports and orchestrates:
- audit.py: Supabase client, audit/event persistence, replay, registry, evaluations, traces, legal holds, policies and webhooks.
- baseline.py: baseline response and message extraction.
- bdi.py: BDI observation; bdi.py itself imports extract_text from baseline.py.
- circuit_breaker.py: request gate, global open/closed state and per-agent/per-session counters.
- embeddings.py: embedding generation and novelty calculation.
- compliance_report.py: process-local compliance event store.
- policy_engine.py and org_policy_engine.py: tool-level and organisation policy decisions.
- pulse_feed.py: process-local event feed.
- session_store.py: process-local session scoring and isolation fallback.
- refusal.py: refusal-text classification.
- synthesis_engine.py: local audit-chain analysis and background runner; synthesis_engine.py imports Logger and audit_logger from audit.py.
- drift.py, swarm.py, shadow.py, topology.py and threat_classifier.py: risk/analytics calculations.
- legal_hold.py, passport.py and incident_report.py: legal-hold state, passport and evidence package generation.
- webhook_engine.py: asynchronous signed webhook delivery.
- trace_ingestion.py and evaluation_service.py: trace normalization and evaluation-case execution.

### Internal module-to-module imports observed

| Caller | Dependency | Purpose |
|---|---|---|
| bdi.py | baseline.py | Reuses message text extraction |
| audit.py | session_store.py | Converts persisted agent session rows to/from SessionState |
| synthesis_engine.py | audit.py | Reads the local audit logger chain for forensic pattern analysis |
| main.py | Most backend modules | Route composition, orchestration and shared-state coordination |

No direct circular import was identified in this inspected graph. Runtime coupling through shared objects and callbacks still exists even without circular imports.

## 3. Shared state inventory

| State object | Owner | Keying / scope in source | Durable path | Main concern |
|---|---|---|---|---|
| feed | main.py / PulseFeed | One process-wide deque; no org key | No | Events and recent prompt text are shared; novelty scoring reads this shared feed |
| bdi_state | main.py / BDIState | One process-wide BDIState | No | One organisation's observations can influence another's BDI score |
| circuit_breaker | main.py / CircuitBreakerMiddleware | One global state; cooldown keyed agent_id; turn counter keyed session_id | Optional singleton DB state | Tenant-local IDs can collide; one global trip affects all traffic |
| session_store | session_store.py | Sessions keyed (org_id, session_id); isolation keyed (org_id, agent_id) | Optional durable Supabase paths for sessions and isolation | Better tenant key pattern, but reset is global and fallback is process-local |
| drift_engine | drift.py | One process-wide map keyed session_id only | No | Same session ID across tenants shares drift window |
| compliance_store | compliance_report.py | One process-wide deque; no org key | No | Compliance exports can mix blocked events across organisations |
| legal_hold_manager | legal_hold.py | One process-wide dictionary keyed hold_id; dedupe key lacks org_id | Separate DB persistence exists but manager is still local | Hold state and deduplication are not tenant-aware; manager and DB are separate state paths |
| audit_logger | audit.py | One local append-only chain in process | DB audit writes are separate methods | Synthesis reads local chain; multi-worker instances may see different local histories |
| _agent_cache | main.py | Keyed agent_id only | No | Registration cache may collide if agent IDs are tenant-local |
| _org_cache | main.py | Keyed API-key digest | No | Tenant key cache is naturally credential-scoped; TTL/invalidation behaviour needs separate review |
| swarm_detector | swarm.py | Stateless detector configuration; events passed per call | Input comes from audit query | Detector itself is not a state store; tenant safety depends on source event query |
| threat_classifier | threat_classifier.py | Module-level classifier instance; classification input passed per call | No | Appears calculation-oriented; confirm no mutable per-tenant history before changing |
| synthesis_runner | synthesis_engine.py | One daemon thread and last-report cache per process | Reads local audit logger | Each application worker can run its own loop and produce its own report |

## 4. Runtime call paths

### A. Chat proxy /v1/chat/completions

Observed path includes:
1. Resolve organisation from X-API-Key.
2. Calculate request text/entropy and run request gating.
3. BDI observation uses the global bdi_state object.
4. Novelty calculation reads recent text from the global feed; embeddings are generated by embeddings.py.
5. Tool policy evaluation uses policy_engine.py; organisation policy evaluation uses org_policy_engine.py.
6. Circuit breaker gates the request through the global circuit_breaker object.
7. Input/output/policy events are appended to the global feed.
8. Audit/event persistence is handled through SupabaseAuditClient.

Important: the earlier BDI audit separately established that the route's provisional circuit-breaker call receives a zero BDI score before the actual BDI observation is recorded. That remains a confirmed ordering defect from the pinned source.

### B. Agent interception /intercept

Observed orchestration connects several feature domains:
- Resolve tenant identity and agent/session context.
- Check agent isolation through the durable isolation adapter or local SessionStore fallback.
- Record session turn / BDI state through durable session persistence or local SessionStore.
- Record drift in DriftEngine.
- Classify threat and compute shadow/trust signals.
- Evaluate organisation policy and circuit-breaker decisions.
- On qualifying conditions, create legal holds, append feed/audit events and dispatch webhooks.
- Run swarm-related checks against recent audit events and may trigger agent isolation.

This is a high-coupling orchestration path. It needs explicit contracts and a documented event order so one feature does not partially update state while another fails.

### C. AGT bridge /agt/bridge

The bridge currently calls local SessionStore and DriftEngine directly, then the global circuit breaker, feed and audit persistence. The route does not use the same tenant-aware durable session helper path as /intercept in the inspected source. This creates different state semantics for two ingestion paths.

### D. Analytics and topology

- /swarm/detect loads recent events, then passes them to SwarmDetector.
- /shadow/score combines agent registration lookup, DriftEngine state and recent event history.
- /topology loads recent events and the agent registry, then passes DriftEngine.get_drift as a callback to build_topology.
- /drift routes query the global DriftEngine instance.

These analytics are only as tenant-safe as their input queries and state keys. A pure calculation module does not make an unscoped input safe.

### E. Legal hold and evidence workflow

LegalHoldManager creates and mutates local hold state. main.py also writes hold records through SupabaseAuditClient and uses incident_report.py to assemble evidence packages. The local manager and durable audit records are separate stores; there is no single transactional boundary spanning both. Failures between local creation, database persistence, feed emission and webhook delivery can leave partial state.

### F. Synthesis background process

FastAPI lifespan starts and stops SynthesisEngineRunner when the feature is enabled. The runner starts a daemon thread, periodically calls ForensicAuditor, reads audit_logger's local chain and caches last_report in process memory. Multi-worker deployments can therefore run multiple independent synthesis loops with different local chains and report caches. Confirm deployment worker count and intended execution ownership before treating reports as globally complete.

## 5. Cross-feature coupling and conflict register

| ID | Coupling / conflict | Evidence-based concern | Recommended design boundary |
|---|---|---|---|
| DEP-01 | main.py owns orchestration for nearly all domains | Route logic and feature internals are tightly interleaved | Keep main.py as API adapter; move domain decisions behind feature service interfaces in small steps |
| DEP-02 | Feed is consumed by novelty, dashboard, alerts and event reporting | Shared event queue is both telemetry and model input; tenant context is absent | Separate tenant-scoped telemetry from feature-specific recent-context windows |
| DEP-03 | BDI and Drift are independent session-risk stores | BDI is global; Drift key omits org; SessionStore has tenant-aware keys | Establish one tenant/session context contract and decide authoritative state ownership |
| DEP-04 | Circuit breaker mixes global and tenant-specific state | Global trip, agent cooldown and session counter use different scopes | Explicitly split platform kill switch from tenant/agent/session controls |
| DEP-05 | Legal hold local manager and DB persistence are separate | No transaction spans manager, DB, feed and webhook | Make persistence authoritative; treat feed/webhooks as derived notifications |
| DEP-06 | Compliance store is separate from audit ledger | Blocked events are held in a local deque without tenant identity | Persist tenant-scoped compliance events and generate exports from authoritative records |
| DEP-07 | Agent registry cache and lookups use agent_id only | If agent IDs are tenant-local, one tenant can reuse another's cache/registry identity | Decide global-vs-tenant agent identity; enforce the same rule in DB constraints and cache keys |
| DEP-08 | AGT bridge and /intercept use different session state paths | One uses local store directly; the other uses durable helper switches | Reuse one ingestion service and one persistence policy |
| DEP-09 | Synthesis is a process-local background thread | Multiple workers can duplicate jobs and disagree on report state | Move to a single scheduled worker/queue with durable run records and idempotency |
| DEP-10 | Reset route spans unrelated features | A single route clears feed, BDI, sessions, circuit breaker, drift, legal holds and agent cache | Replace broad reset with scoped, separately authorised maintenance actions; preserve forensic evidence |
| DEP-11 | Audit persistence adapter serves many domains | audit.py combines event ledger, agent state, legal holds, webhooks, registry, evaluation, replay and traces | Keep it as persistence infrastructure temporarily; define domain-specific repository interfaces before splitting |

## 6. Ownership and dependency rules for the registry

1. Every feature has one owner module/service and one public interface.
2. main.py may authenticate, validate transport schemas and orchestrate service calls; it should not directly manipulate another feature's private dictionaries or internal state.
3. Every state object declares its scope: platform, tenant, agent, session, request or derived cache.
4. Every tenant-scoped key includes org_id unless the identifier is explicitly globally unique and enforced as such.
5. The authoritative state store is identified. In-memory state is a cache/fallback, not silently treated as durable truth.
6. Cross-feature communication uses typed service calls or versioned events with producer, consumer, schema, idempotency and failure behaviour.
7. Side effects such as legal-hold persistence, isolation, audit write and webhook delivery need an explicit ordering and retry policy.
8. Background jobs have one declared owner, durable job/run state and duplicate-execution protection.
9. Feature reset/recovery operations must be scoped and audited; evidence stores must not be erased by ordinary runtime reset.
10. FEI should check registry coverage, import cycles, undeclared direct state access, unscoped keys, missing contract tests and unowned background tasks.

## 7. Recommended correction sequence

1. Do not refactor yet. Review the registry and this dependency map first.
2. Define canonical RequestContext: org_id, actor_id, actor_type, role/capabilities, request_id, trace_id and session_id.
3. Decide which circuit-breaker behaviours are platform-global and which are tenant/agent scoped.
4. Consolidate /intercept and /agt/bridge behind one runtime ingestion service and one state-persistence strategy.
5. Tenant-scope BDI, drift, feed, compliance, legal holds and caches; preserve SessionStore's composite-key pattern.
6. Make legal-hold persistence authoritative and decouple notifications from the transaction.
7. Move synthesis to a single durable worker if the deployment has multiple app workers or needs consistent reports.
8. Replace broad reset with explicit scoped operations and evidence-preserving safeguards.
9. Add integration tests for cross-feature event order, duplicate delivery, partial failures, concurrent updates, tenant ID collisions and multi-worker behaviour.

## 8. Evidence boundary

- Findings are based on the pinned source commit stated above and inspected Python modules.
- The import and call graph is a source inspection, not a complete static-analysis output or runtime trace.
- The audit did not inspect live Render worker count, deployed environment flags, Supabase live contents or production traffic.
- Some state paths are feature-flag dependent: durable session state, durable isolation and durable circuit-breaker persistence can change which adapter is active. The process-local singletons still exist in source.
- The AGT bridge and intercept path differences are source-level observations; their runtime impact requires controlled tests.
- No code, schema, production service or deployment was modified.