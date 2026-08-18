# Governed Remediation and Continuous Verification

**Implementation status:** a local, planning-only listener slice now accepts
only an attested diagnosis committed to the injected PRD03 ledger, validates
its exact scope, listener, service, evidence-profile, runbook, and policy bindings, and
atomically emits one immutable `GovernedRemediationPlan` plus an attested
`PENDING_APPROVAL` decision. Replay binding schema 1.1 uses the stable
diagnosis result and policy-derived plan identity: an identical delivery
within the original plan window replays the original result, while a delivery
at or after expiry fails closed and requires a new evaluated plan. Raw JSON
snapshots are inspection-only. Local reconstruction requires an exact,
purpose-bound HMAC envelope and an injected trusted time; fully rehashed inner
state, wrong keys, altered envelope metadata, and expired plans are rejected.
This HMAC adapter does not provide durable anti-rollback state or a managed
production signing identity. The slice deliberately has no grant issuance,
approval, execution, verification, reconciliation, file, network, OCI, or
Terraform side effect. Those later stages and the production ADB state/outbox,
Object Storage artifact, and Log Analytics projection adapters remain
target-only.

## Problem

The framework can correlate an operational signal, produce a candidate plan,
and evaluate risk, but a recommendation, API response, or Function invocation
does not prove that a workload recovered. Unbounded automation could also turn
an incomplete diagnosis, stale telemetry, duplicated event, or forged approval
into a production change with an uncontrolled blast radius.

This PRD defines the governed execution and verification contract for the OCI
AIOps Framework. It separates planning, policy evaluation, approval, database
execution, and verification. Read-only diagnosis may run automatically. Every
mutating action is an explicit, signed, scoped, expiring DBA-approved command,
and an incident is resolved only after independent evidence shows stable
recovery.

The contract is intentionally stricter than the local demo. The local HMAC
approval contract and dry-run/default-deny controls are implemented and tested
locally. Live API Gateway callbacks, Vault-backed secrets, durable ADB nonce,
execution-marker, workflow-state, and transactional-outbox commits, Queue
transport commands, Object Storage artifact persistence, Log Analytics
operational/audit projections, live evidence adapters, and separate
executor Functions are target-only until the deployment and tests prove them.

## Business value

- Reduce mean time to recovery by automating evidence collection and bounded,
  repeatable recovery steps.
- Reduce operational risk by making authorization specific to one incident,
  plan, action, parameter set, resource, policy version, and time window.
- Prevent false resolution by requiring independent Database Management,
  database/service probe, Log Analytics, and, when available, APM/business
  transaction evidence for a five-minute stabilization window.
- Preserve an auditable chain from signal to plan, DBA approval, executing
  identity, actual resource state, compensating action, and verification result.
- Make automation safe to operate with at-least-once delivery, duplicate
  suppression, stale-event rejection, bounded retry, and explicit escalation.

## Personas

| Persona | Need and authority boundary |
| --- | --- |
| Incident operator | Reviews the evidence packet, impact, plan, and verification state; may request or route DBA approval but cannot create execution authorization by editing workflow data. |
| DBA approver | Authenticates as an authorized DBA and approves one exact, bounded mutation for one incident and target before expiry; owns the operational risk decision. |
| Service/application owner | Supplies business transaction probes, maintenance context, and impact confirmation; does not bypass the DBA approval contract. |
| AIOps planner/evaluator | Produces and rejects candidate plans using evidence and policy; has no workload mutation IAM. |
| Approval handler | Authenticates and validates the signed grant, consumes its nonce and execution marker durably once in the same ADB transaction as the outbox entry, and publishes an approved command from that outbox; cannot execute a workload action. |
| Database action executor | Performs only an approved, allowlisted database action through a typed adapter and separate executor identity; cannot interpret arbitrary SQL or shell. |
| Verification reconciler | Reads independent telemetry, reconciles actual state, and declares resolved, retry, rollback/compensation, or escalation; cannot mutate the workload. |
| Platform/security owner | Versions policy, allowlists identities and resources, audits grants and actions, and blocks deployment until the target controls are proven. |

## User journeys

1. **Automatic diagnosis.** A database listener, archiver, capacity, or
   performance signal arrives. The system correlates bounded evidence, runs
   read-only diagnostics automatically, and stores an incident-linked evidence
   packet. No mutation is attempted.
2. **Governed listener recovery.** For a confirmed listener-down condition, the
   planner proposes one bounded listener recovery action. The evaluator checks
   preconditions and requires a DBA grant. The approval handler validates and
   consumes the grant once. The database executor acts only on the named
   listener and the verifier observes recovery for five minutes.
3. **FRA/archiver remediation.** For an archiver or FRA condition, the planner
   captures destination, FRA, redo, backup, and Data Guard evidence. A DBA may
   approve one allowlisted recovery operation with an exact destination and
   byte/object limit. If preconditions fail or the operation worsens transport
   health, execution stops, reconciles actual state, applies the declared
   compensation when safe, or escalates.
4. **Uncertain recovery.** If any required source is stale, missing, delayed,
   contradictory, or shows a new bottleneck, the verifier returns
   `INCONCLUSIVE` or `FAILED`, keeps the incident open, and requests retry,
   rollback/compensation, or human escalation. It never infers recovery from
   an accepted command.
5. **Duplicate or late delivery.** A duplicate, replayed, or late event maps
   to the existing incident and checkpoint. It cannot create a second execution
   authorization or repeat an action whose nonce, execution key, or step has
   already been consumed.

## Scope

### In scope

- A typed workflow from detection through plan, evaluation, DBA approval,
  database execution, continuous verification, and terminal resolution or
  escalation.
- Explicit boundaries and IAM separation for planner, evaluator, approval
  handler, database executor, and verifier.
- Read-only Database Management, Log Analytics, Monitoring, APM, Operations
  Insights, topology, and database/service probe evidence.
- Bounded listener recovery and FRA/archiver remediation examples with
  preconditions, compensating/rollback behavior, and blast-radius limits.
- Signed, scoped, expiring approval, ADB-authoritative single-use nonce and
  execution-marker consumption, transactional outbox, action/parameter/resource
  allowlists, idempotency, reconciliation, immutable large Object Storage
  evidence, searchable Log Analytics audit projections, and verification evidence.
- Local demo status and a proof gate for moving from dry-run/reference design
  to live OCI execution.

### Implementation status

| Control | Status |
| --- | --- |
| Local HMAC grant signing and validation | The strict local execution gate re-verifies the raw signed envelope supplied to the call, compares exact detached request bindings, enforces approver/key allowlists and expiry, and atomically consumes both the nonce and a nonce-independent execution marker through an injected replay port. Managed signing, authenticated DBA identity, and a production ADB replay/transactional-outbox adapter are not implemented. |
| Local dry-run default, evaluator tri-state decision, and executor allowlist | The strict listener/archiver lane enforces typed parameters, exact action-specific preconditions, timeout, attempt limit, compensation, executor identity, and a default-deny execution gate. Execution remains simulation-only; no OCI mutation adapter is enabled. |
| Local replay guard | Scoped idempotency, conditional leases, fencing tokens, and reconstructed-store replay are implemented behind injected local ports. The PRD03-to-PRD04 planner uses snapshot schema 1.1, stable diagnosis/plan-identity input binding, original-window replay, explicit expiry denial, and purpose-bound local HMAC snapshot authentication. A valid older signed snapshot can still be replayed before expiry because monotonic durable generations are not implemented. The authenticated ADB state/outbox adapter, Queue/DLQ transport adapters, and managed-key snapshot verification are not implemented. |
| Local normalization and serialization | Shared recursive credential/content redaction, pointer-only persistence, payload limits, and adversarial fixtures are implemented. Production provenance, ADB reference/digest metadata, Object Storage artifact, Log Analytics projection, and service-authentication adapters are not implemented. |
| Local ingress trust and event freshness | Exact local trust scope, explicit fixture provenance, and injected trusted-clock age checks are implemented. The fixture authority is not a production identity provider. |
| Local verifier | Canonical profiles for compute scaling, listener restart, and archiver remediation enforce exact target/action/execution scope, permitted independent sources and actors, post-action ordering, trusted-clock freshness, and a shared 300-second observation window. Providers remain deterministic local fixtures; live OCI evidence adapters are not implemented. |
| Live API Gateway approval ingress, Vault secret retrieval, ADB workflow/checkpoint/nonce/execution-marker/reconciliation and transactional-outbox persistence, Queue retries/DLQ transport, Object Storage artifacts, Log Analytics audit projections, and live evidence collectors | Target-only; deployment-ready only after integration and failure testing proves the contract. |
| Separate planner, evaluator, approval-handler, database-executor, and verifier Functions | Logical target catalog only. Terraform deploys no combined Function or Connector while separate identities, restricted egress, and authenticated durable adapters remain undefined. |
| Live mutating database actions | Disabled until approval, typed allowlists, rollback/compensation, audit, and five-minute independent verification are proven. |

## Requirements

| ID | Requirement |
| --- | --- |
| PRD04-REQ-001 | The workflow SHALL keep planner, evaluator, approval handler, database executor, and verifier as separate logical boundaries: planner proposes, evaluator decides, approval handler authorizes, executor mutates, and verifier observes/reconciles. Planner, evaluator, and verifier SHALL have no workload mutation IAM. |
| PRD04-REQ-002 | Read-only diagnostics SHALL be runnable automatically when their source, query, time range, resource, and result size are allowlisted; diagnostics SHALL never be treated as a mutation or as resolution evidence. |
| PRD04-REQ-003 | Every candidate mutation SHALL produce a versioned `RemediationPlan` with an incident ID, plan digest, required-evidence-profile ID and digest, exact action type, canonical parameters, target tenancy/compartment/resource/type, exact action-specific preconditions, expected outcome, blast-radius limit, timeout, retry limit, compensation/rollback plan, policy version, evidence references, issuance time when present, and expiry. The digest SHALL use the specified canonicalization and digest algorithm and SHALL omit only the `planDigest` field from its own input. ADB SHALL store the authoritative plan, digest, policy binding, lifecycle state, and immutable Object Storage evidence references. |
| PRD04-REQ-004 | The evaluator SHALL return `APPROVED`, `PENDING_APPROVAL`, or `REJECTED` using versioned policy and evidence; it SHALL have no IAM permission to execute, approve, or mutate any database, compute resource, network, storage resource, or configuration. |
| PRD04-REQ-005 | Every mutating action SHALL require a signed, scoped, expiring `ApprovalGrant` from an authorized DBA bound to the incident, plan digest, required-evidence-profile ID and digest, exact action and parameters plus parameters digest, target resource, tenancy, compartment, policy version, approver identity, executor identity, execution generation, immutable signing-key version, single-use nonce, issuance time, and expiry. The grant SHALL identify its schema version, canonicalization, signature algorithm, and signature message type; signature input SHALL omit only the `signature` field. The nonce, nonce-independent execution marker, authorization state, and outbox entry SHALL be durably consumed/committed in one atomic ADB transaction before execution. Queue delivery or a Log Analytics event SHALL never constitute consumption authority. |
| PRD04-REQ-006 | The database executor SHALL use a separate identity and default-deny enforcement with independent action, parameter, and resource allowlists; it SHALL reject generic SQL, arbitrary SQL text, generic shell/OS command execution, unrecognized parameters, out-of-scope resources, missing grants, expired grants, and replayed execution keys. |
| PRD04-REQ-007 | Listener recovery SHALL be limited to one named client or SCAN listener per approved execution, require listener/service-registration evidence, target identity and redundancy checks, one bounded attempt, a timeout, and a connection/service probe; failed recovery SHALL stop further attempts and escalate or apply only a declared safe compensation. |
| PRD04-REQ-008 | FRA/archiver remediation SHALL require pre-action FRA utilization, archive-destination, redo-rate, backup/retention, transport, role, and alert-log evidence; exact destination/object/byte limits; no Data Guard role transition; and DBA approval. Session termination, database restart, Data Guard role transition, storage deletion, and configuration changes SHALL remain approval-required and MAY be escalation-only. |
| PRD04-REQ-009 | Before diagnostic evidence collection and planning, the evidence correlator SHALL select and bind a versioned `requiredEvidenceProfile` from the registered target capabilities, canonical journey, and normalized incident source. The planner and evaluator SHALL validate the same profile ID and digest and SHALL NOT replace or weaken it. The verifier SHALL return `RESOLVED` only when its required independent evidence passes for a continuous five-minute stabilization window: Database Management Full recovery/health or an explicitly approved provider-health fallback, a successful database or service probe, no continuing fresh matching Log Analytics signature when Log Analytics originated the detection or is eligible and named by the profile, and APM/business transaction recovery when instrumented. Stale or missing required telemetry SHALL be `INCONCLUSIVE`; unavailable optional enrichment SHALL be recorded but SHALL NOT block a profile that is otherwise satisfied. A target that cannot meet the profile is ineligible for live mutation and SHALL escalate. |
| PRD04-REQ-010 | Dry-run output, a successful API response, Function invocation, or action-accepted receipt SHALL never resolve an incident and SHALL never serve alone as recovery evidence; partial execution SHALL first reconcile actual state, then perform bounded retry, declared rollback/compensation, or escalation. |
| PRD04-REQ-011 | The workflow SHALL make execution idempotent across duplicate, replayed, and late events using incident/step/execution keys, ADB conditional state, single-use grants, fencing generations, expiry, and an atomic transactional outbox; a duplicate or late event SHALL not repeat a mutation or reopen a completed step without a new evaluated plan and grant. Queue and Streaming SHALL remain transport only, and Log Analytics SHALL remain a non-authoritative searchable projection. |
| PRD04-REQ-012 | The implementation SHALL commit the authoritative record for plan, decision, grant, nonce/execution-marker consumption, executor identity, preconditions, action receipt, actual-state reconciliation, compensation/rollback, evidence timestamps/sources, and terminal outcome in ADB. Immutable large proof/evidence artifacts SHALL reside in Object Storage with references/digests in ADB, and searchable operational/audit events SHALL be projected to Log Analytics only after the ADB commit. The implementation SHALL prove negative authorization, expired/replayed approval, partial evidence, shifted bottleneck, rollback, projection delay/failure, and deployment-readiness controls before enabling live mutation. |

## Interfaces

### Boundary contracts

| Component | Receives | Produces | Must not do |
| --- | --- | --- | --- |
| Planner | Detection, evidence references, resource identity, approved runbook catalog, policy context | Candidate `RemediationPlan` and digest | Approve, sign, consume a nonce, call mutating APIs, run arbitrary SQL/shell, or widen scope beyond evidence. |
| Evaluator | Candidate plan, evidence freshness, topology, policy version, current incident state | Decision plus reasons, required approval, expiry policy, and policy version | Execute, create an approval grant, or treat model/planner output as authorization. |
| Approval handler | Authenticated DBA response, serialized plan digest, `ApprovalGrant`, ADB incident/authorization state | Accepted/rejected approval event plus ADB-authoritative nonce/execution-marker consumption and transactional outbox record | Execute a database action, accept a grant with altered fields, or use Queue/Log Analytics as authorization authority. |
| Database executor | Approved command, exact plan, ADB-authoritative durable authorization, target resource state | ADB action receipt/pre/post/reconciliation state, Object Storage reference for any large artifact, and verification command | Use generic SQL/shell, discover new targets, exceed limits, substitute an action/parameter, or treat an audit projection as authorization. |
| Verifier | Read-only telemetry and probes, action receipt, plan expected outcome, stabilization clock | `VerificationResult` and next state: `RESOLVED`, `INCONCLUSIVE`, `RETRY`, `ROLLBACK`, or `ESCALATE` | Mutate the workload, rely on executor success, or resolve on one source. |

### `RemediationPlan`

The canonical plan is immutable after digesting. Serialize it as UTF-8 using
RFC 8785 JSON Canonicalization Scheme (JCS). `planDigest` is `sha256:` plus
the lowercase hexadecimal SHA-256 digest of the canonical plan after omitting
only `planDigest`; every other permitted field, including `schemaVersion`,
`canonicalization`, and `digestAlgorithm`, is inside the digest. A changed
field therefore changes the digest and requires a new plan and evaluation;
the executable local 1.0 parser rejects unknown fields.

```json
{
  "schemaVersion": "1.0",
  "canonicalization": "RFC8785",
  "digestAlgorithm": "SHA-256",
  "incidentId": "inc-001",
  "planId": "plan-001",
  "requiredEvidenceProfile": "listener-exadb-d-v1",
  "requiredEvidenceProfileDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "actionType": "restart_database_listener",
  "parameters": {
    "listenerId": "listener-catalog-001",
    "serviceName": "orders-service",
    "scope": "client",
    "maxAttempts": 1,
    "timeoutSeconds": 120
  },
  "target": {
    "tenancyId": "ocid1.tenancy.oc1..example",
    "compartmentId": "ocid1.compartment.oc1..example",
    "resourceId": "ocid1.database.oc1..example",
    "resourceType": "database"
  },
  "preconditions": [
    "listener_down",
    "maintenance_suppression_cleared",
    "resource_identity_verified",
    "redundancy_verified",
    "service_registration_captured"
  ],
  "expectedOutcome": "Listener registration and service probe recover.",
  "blastRadius": {"maxListeners": 1, "maxResources": 1},
  "retryLimit": 0,
  "compensation": "stop_and_escalate",
  "policyVersion": "policy-2026-07-17",
  "evidenceRefs": ["object://evidence/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
  "issuedAt": "2026-07-17T17:40:00Z",
  "expiresAt": "2026-07-17T18:00:00Z",
  "planDigest": "sha256:4c61bba835b773186daf82465774d8e4ef2e0387a3b40f531f0521f9542436c4"
}
```

### `ApprovalGrant`

Serialize the grant as UTF-8 using RFC 8785 JCS. The signature input omits only
the `signature` field and includes every other field, including
`schemaVersion`, `canonicalization`, `signatureAlgorithm`,
`signatureMessageType`, and the immutable `signingKeyId` version.
`parametersDigest` is `sha256:` plus the lowercase hexadecimal SHA-256 digest
of the RFC 8785 canonical UTF-8 `parameters` object. The checked-in example
below is the exact executable local HMAC fixture; `x` repeated 32 times is its
test-only key. A production adapter is target-only and must replace HMAC with
OCI Key Management `RAW` signing plus an immutable key-version OCID without
weakening or renaming any scope binding. The approval handler authenticates the
DBA identity through the deployment's identity boundary, verifies the
signature, exact plan digest, and parameter digest, checks scope and expiry,
and atomically changes the nonce and execution marker from unused to consumed
in the same ADB transaction as the authorization state and outbox entry. A
nonce is never reusable, including after a failed or timed-out execution.

```json
{
  "schemaVersion": "1.0",
  "canonicalization": "RFC8785",
  "signatureAlgorithm": "HMAC-SHA-256-LOCAL-ONLY",
  "signatureMessageType": "RAW",
  "signingKeyId": "local-test-key-v1",
  "incidentId": "inc-001",
  "planDigest": "sha256:4c61bba835b773186daf82465774d8e4ef2e0387a3b40f531f0521f9542436c4",
  "requiredEvidenceProfile": "listener-exadb-d-v1",
  "requiredEvidenceProfileDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "actionType": "restart_database_listener",
  "parameters": {"listenerId": "listener-catalog-001", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120},
  "targetResourceId": "ocid1.database.oc1..example",
  "tenancyId": "ocid1.tenancy.oc1..example",
  "compartmentId": "ocid1.compartment.oc1..example",
  "policyVersion": "policy-2026-07-17",
  "approverIdentity": "dba@example.com",
  "executorIdentity": "database-executor",
  "executionGeneration": 1,
  "nonce": "local-example-nonce-001",
  "issuedAt": "2026-07-17T17:45:00Z",
  "expiresAt": "2026-07-17T18:00:00Z",
  "parametersDigest": "sha256:f346b4eee33b31474bd565ef9888f1eeefdc8562a9f6aca8f042a032f37759ac",
  "signature": "0c4f21d3e56e1e0ea50cfdfe0d52634b7723a9533bc644fe2b923ac605db1d51"
}
```

### Required evidence profile

Before diagnostic evidence collection and planning, the evidence correlator
selects and binds the profile from the registered target capability matrix,
canonical journey, and normalized incident source. The planner and evaluator
validate the same profile ID and digest before approval; neither can replace
or weaken the binding. Every source is classified as
`required_current`, `required_if_eligible`, `optional_enrichment`, or
`unavailable`. Database Management Full is preferred and required for the
initial live ExaDB-D path; a Base Database target can use an approved
provider-health fallback only when the policy and acceptance tests define
equivalent current health. Log Analytics is required when it originated the
detection or when an eligible signature is a declared recovery gate. APM is
required when the affected service is instrumented. Ops Insights, SQL
Insights, AWR, and ADDM are optional historical enrichment for immediate
verification. The profile ID and digest are bound into the plan, grant, and
verification result.

### `VerificationResult`

The local demo returns a deliberately compact, in-process `VerificationResult`
with exactly `resolved`, `confidence`, `checks`, and `follow_up`. It is not an
auditable production artifact and does not claim live OCI observations. A
target deployment may additionally emit the richer artifact below, but that
artifact is target-only design work and is not implemented by this repository.
Its authoritative status, bindings, and artifact reference belong in ADB; a
large immutable proof body belongs in Object Storage, and a searchable summary
may be projected to Log Analytics only after the ADB commit.

Local shape:

```json
{"resolved": false, "confidence": 0.0, "checks": [], "follow_up": ["await independent telemetry"]}
```

Target-only auditable artifact shape:

```json
{
  "schema_version": "1.0",
  "incident_id": "inc-...",
  "plan_digest": "sha256:...",
  "required_evidence_profile": "listener-exadb-d-v1",
  "required_evidence_profile_digest": "sha256:...",
  "status": "RESOLVED",
  "stabilization_window_seconds": 300,
  "action_completed_at": "2026-07-17T18:00:00Z",
  "window_started_at": "2026-07-17T18:00:01Z",
  "window_ended_at": "2026-07-17T18:05:01Z",
  "observations": [
    {"source": "Database Management", "source_identity": "verification-reconciler", "name": "recovery_health", "status": "PASS", "observed_at": "..."},
    {"source": "database_service_probe", "source_identity": "independent-probe", "name": "connect_and_query", "status": "PASS", "observed_at": "..."},
    {"source": "Log Analytics", "source_identity": "log-query-adapter", "name": "fresh_matching_signature_absent", "status": "PASS", "observed_at": "..."},
    {"source": "APM", "source_identity": "apm-query-adapter", "name": "business_transaction", "status": "PASS", "observed_at": "..."}
  ],
  "telemetry_freshness": "FRESH",
  "actual_state_digest": "sha256:...",
  "next_action": "close_incident",
  "evidence_refs": ["object://evidence/..."],
  "verifier_identity": "verification-reconciler"
}
```

The executable local 1.0 plan and grant parsers are exact-schema and reject
unknown fields. The broader additive-field compatibility policy remains
target-only until a versioned translation/relay adapter is implemented and
tested. Such an adapter must preserve unknown supported-minor fields and keep
them inside canonical plan digests and approval signatures so intermediaries
cannot discard or alter them without invalidating authorization.

Every required observation must be timestamped after action completion, remain
fresh through the full window, and come from the source identity named in the
profile rather than from the executor receipt. APM/business transaction
evidence is required when the service is instrumented and otherwise recorded
as `NOT_INSTRUMENTED`, not silently omitted. A stale or missing required source
is `INCONCLUSIVE`, not `PASS`; a missing optional enrichment source is a
recorded coverage gap.

### Bounded action examples

**Listener recovery.** Preconditions are a matching listener-down signal,
fresh listener and service-registration evidence, a target resource equal to
the incident resource, a healthy redundant path, no active Data Guard role
transition, and no conflicting maintenance/change lock. The only automatic
candidate is a typed restart of the one named listener with one attempt and a
short timeout. It cannot restart the database, change listener configuration,
or restart multiple listeners. If the action partially completes, the executor
reads listener and service state; it does not retry by default. It may apply a
declared routing/registration compensation only if that inverse action is
allowlisted and separately covered by the grant; otherwise it escalates.

**FRA/archiver remediation.** Preconditions are fresh FRA utilization,
destination health, archiver error and redo backlog evidence, backup/retention
proof for any named recovery object, Data Guard role and transport state, and
no role transition. The plan names one destination or an exact approved
artifact set and a maximum byte/object limit. The executor uses a typed,
allowlisted runbook adapter; it does not accept SQL text or shell commands.
Storage deletion, retention changes, destination changes, and role transitions
are approval-required and can be escalation-only. If transport, FRA pressure,
or archiver state worsens, the executor stops, reconciles actual state, applies
the approved inverse operation when safe, or escalates without expanding the
target set.

For ExaDB-D, the executor uses an explicitly reviewed Exadata Database Service
API or a target-specific typed guest-operation adapter with a separate
identity, exact schema, resource scope, timeout, attempt limit, and
compensation contract. ExaCLI is read-only diagnostic evidence and never a
mutation interface. If no reviewed typed interface exists for the requested
listener or FRA action, the action is escalation-only. Base Database Service
uses the same contract through its own typed provider adapter.

## Failure modes

| Failure | Required behavior |
| --- | --- |
| Required telemetry is missing, stale, or contradictory | Mark verification `INCONCLUSIVE`, retain the incident open, and collect fresh evidence or escalate. Record unavailable optional enrichment without blocking an otherwise satisfied profile. |
| Negative authorization or modified grant | Reject before execution, record the reason, and do not consume a valid different grant or attempt a mutation. |
| Expired or replayed grant/nonce | Reject; a consumed nonce remains consumed. Re-evaluate and obtain a new grant for any later attempt. |
| Duplicate or late event | Return the existing ADB checkpoint or record a late observation in ADB and project it to Log Analytics; never repeat a mutation. |
| API accepted but resource unchanged | Reconcile actual state; classify as failed and use bounded retry, compensation/rollback, or escalation. |
| Function timeout or Queue redelivery | Use ADB-authoritative lease/checkpoint state, fencing generation, and execution key; retry only the current bounded step. Queue redelivery has no state authority. |
| Partial listener/FRA execution | Stop at the blast-radius limit, read actual state, apply only declared compensation/rollback, and escalate if uncertain. |
| Shifted bottleneck | If the original signal clears but a new resource, dependency, transaction, or database bottleneck appears, do not resolve; create a follow-on diagnosis/escalation with new evidence. |
| Required verifier source outage | Treat the missing required source as inconclusive, continue observation within a bounded window, and escalate rather than infer success. An optional source outage remains a recorded coverage gap. |
| Policy or allowlist drift | Reject the plan and require re-planning under the current policy version; never fall back to generic execution. |
| Control-plane outage or backlog | Preserve the incident, grant, lease, and outbox state durably in ADB, alert through the independent notification path, and prevent unleased or expired work from executing. Log Analytics or transport outage must not change the authoritative state. |

## Acceptance criteria

| ID | Acceptance criterion |
| --- | --- |
| PRD04-AC-001 | A workflow trace and IAM review show planner, evaluator, approval handler, database executor, and verifier boundaries; planner, evaluator, and verifier receive explicit mutation-deny tests, and only the executor identity can reach a typed mutating adapter. |
| PRD04-AC-002 | A read-only listener, FRA, wait, and capacity diagnostic runs automatically with an allowlisted query/time/resource scope; the resulting incident remains unresolved when no corrective action and independent recovery evidence exist. |
| PRD04-AC-003 | Serialized plan fixtures contain all required `RemediationPlan` fields and prove RFC 8785 UTF-8 canonicalization plus SHA-256 digesting after omitting only `planDigest`; changing any other permitted field changes the digest and invalidates the prior decision/grant, while the exact local 1.0 parser rejects unknown fields. |
| PRD04-AC-004 | Negative authorization tests prove evaluator/planner/verifier cannot invoke a mutation, and a policy decision alone cannot authorize the executor. |
| PRD04-AC-005 | Approval tests prove schema version, RFC 8785 canonicalization, signature algorithm and RAW message type, immutable signing-key version, incident, plan digest, required-evidence-profile ID/digest, exact action and parameters, RFC 8785/SHA-256 parameters digest, target resource, tenancy, compartment, policy, DBA identity, executor identity, execution generation, nonce, issuance time, and expiry are all checked. The signature input omits only `signature`; changing any other field invalidates it. The nonce, nonce-independent execution marker, authorization state, and outbox entry are atomically committed once in ADB and cannot be replayed after success, failure, timeout, restart, or a second nonce for the same execution generation. |
| PRD04-AC-006 | Executor tests reject generic SQL, generic shell, unknown actions, altered parameters, out-of-scope resources, missing approval, expired approval, and replayed execution keys; dry-run remains the default and logs no mutation. |
| PRD04-AC-007 | A listener recovery test enforces one named listener, one attempt, preconditions, timeout, probe, and blast-radius cap; an unhealthy or partial result stops further attempts and records compensation or escalation. |
| PRD04-AC-008 | FRA/archiver fixtures and integration tests require destination/FRA/redo/backup/transport/role evidence, exact limits, and approval; tests prove storage deletion, session termination, restart, role transition, and configuration changes cannot proceed without approval and may be routed to escalation-only. |
| PRD04-AC-009 | A verifier fixture binds the pre-approved required evidence profile and resolves only after fresh Database Management or approved provider health, an independent database/service probe, every required Log Analytics gate, and APM/business transaction recovery when instrumented all pass continuously for 300 seconds after action completion. Stale or missing required telemetry, a profile mismatch, executor-supplied observations, partial evidence, and a shifted bottleneck return `INCONCLUSIVE` or `FAILED`; unavailable optional enrichment alone does not block success. |
| PRD04-AC-010 | Tests prove dry-run, successful API response, Function invocation, and action-accepted receipt cannot resolve an incident; injected partial execution reconciles actual state and selects bounded retry, rollback/compensation, or escalation, including a rollback test for each live action adapter. |
| PRD04-AC-011 | Duplicate, replayed, and late event tests show one logical execution per incident/step/execution key, one ADB-authoritative result and outbox entry, no second action after nonce consumption, no reopening of a resolved step without a new plan and grant, and no state change caused by Queue/Streaming redelivery or Log Analytics projection lag. |
| PRD04-AC-012 | An audit fixture contains the ADB-authoritative plan, decision, raw signed grant, nonce/execution-marker consumption, identities, preconditions, receipts, actual state, verification observations, terminal outcome, and outbox record; any large proof package is a digest-bound Object Storage artifact, and searchable audit events are Log Analytics projections. The proof package discloses the strict local 300-second fixture verifier, local-only default state backends, simulation-only execution, and missing live adapters, and blocks live API Gateway/Vault/ADB/Queue/Object Storage/Log Analytics/separate-Function promotion until their integration, IAM, failure, and deployment-readiness tests pass. |

## Dependencies

- The local planner, evaluator, raw-grant execution gate, executor, strict
  verifier profiles, orchestrator resume path, models, samples, and tests
  implement the bounded local contract. Production adapters and deployment
  proof remain separate work.
- OCI Database Management health and recovery APIs, database/service probes,
  OCI Monitoring alarms, Log Analytics queries, APM transaction data, and
  Operations Insights evidence must be available with timestamps, resource
  identity, and freshness metadata.
- API Gateway or an equivalent authenticated approval ingress must establish
  the DBA identity and prevent callback tampering.
- OCI Vault must provide signing material without exposing secrets to planner,
  evaluator, verifier, or general Function logs.
- The existing Oracle Autonomous Database (ADB) must be the sole authoritative
  transactional/control store for incidents, checkpoints, plan digests, grant
  state, nonce and execution-marker consumption, leases/fencing generations,
  execution keys, reconciliation, and the transactional outbox.
- OCI Queue must provide transport-only bounded visibility timeout, retry, and
  dead-letter behavior; late messages must be rejected by ADB workflow state.
- Object Storage must retain immutable large proof/evidence artifacts whose
  references and digests are authoritative in ADB. Log Analytics must receive
  searchable operational/audit projections only and must never authorize or
  sequence execution.
- Separate OCI Functions, dynamic groups, and IAM policies must be deployed
  for approval handling, database execution, and verification, with no shared
  mutation identity.
- Typed database runbook adapters, backup/retention evidence, target inventory,
  maintenance/change locks, compensating actions, and rollback procedures must
  be reviewed by DBAs and security owners.
- Current Terraform resources are a reference skeleton. Resource provisioning
  alone does not establish runtime readiness; each dependency requires an
  end-to-end proof against the acceptance criteria.

## Success metrics

- 100 percent of mutating actions have a valid signed grant bound to the exact
  incident, plan digest, action, parameters, target, policy, DBA identity,
  nonce, expiry, and executor identity.
- 100 percent of consumed nonces are durably single-use in ADB, including
  across retries, Function restarts, duplicate delivery, Queue redelivery, and
  Log Analytics projection delay or failure.
- 100 percent of resolved incidents have the four applicable independent
  evidence classes and a continuous five-minute stabilization record.
- 0 successful generic SQL or generic shell executions through the executor;
  0 mutations from planner, evaluator, approval handler, or verifier identities.
- 0 duplicate mutating executions caused by duplicate or late events.
- 100 percent of partial executions have an actual-state reconciliation and a
  recorded retry, compensation/rollback, or escalation outcome.
- Measure detection-to-plan, approval-to-execution, execution-to-verification,
  and resolution latency at p50, p95, and p99, with no increase in unresolved
  incidents caused by stale telemetry being misclassified as recovery.

## Out of scope

- Enabling autonomous production mutation before live identity, approval,
  ADB-backed durable state, rollback, and telemetry verification are proven.
- Generic SQL consoles, arbitrary SQL strings, generic shell/OS execution,
  unrestricted scripts, or model-generated commands.
- Automatic session termination, database restart, Data Guard role transition,
  storage deletion, or configuration change without the exact approval and
  policy gates; any of these may remain escalation-only.
- Replacing DBAs, incident command, change management, backup governance,
  Data Guard operations, or application-owner validation.
- Declaring recovery from dry-run output, an API status code, a Function
  invocation, an accepted action receipt, one telemetry source, or absence of
  fresh data.
- Implementing the live OCI adapters, Terraform IAM, separate Functions,
  dashboards, or test changes in this PRD file. Those are separate delivery
  work and may not be inferred as complete from this document.

## References

### Local design and implementation

- [Reference Architecture](../ARCHITECTURE.md)
- [OCI Functions Catalog](../FUNCTION-CATALOG.md)
- [Runbook](../RUNBOOK.md)
- [Signal Catalog](../SIGNAL-CATALOG.md)
- [Source Alignment](../SOURCE-ALIGNMENT.md)
- [README implementation status](../../README.md#implementation-status)
- [Local approval contract](../../src/oci_aiops_demo/approval.py)
- [Local planner](../../src/oci_aiops_demo/planner.py)
- [Local evaluator](../../src/oci_aiops_demo/evaluator.py)
- [Local executor](../../src/oci_aiops_demo/executor.py)
- [Local verifier](../../src/oci_aiops_demo/verifier.py)

### Official OCI documentation

- [Oracle Functions: Integrating Functions with OCI services](https://docs.oracle.com/en-us/iaas/Content/Functions/Tasks/functionsintegratingwithother.htm)
- [OCI Queue overview](https://docs.oracle.com/en-us/iaas/Content/queue/overview.htm)
- [OCI Vault overview](https://docs.oracle.com/en-us/iaas/Content/KeyManagement/Concepts/keyoverview.htm)
- [OCI Key Management signing algorithms](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/key_management/models/oci.key_management.models.SignDataDetails.html)
- [OCI API Gateway overview](https://docs.oracle.com/en-us/iaas/Content/APIGateway/Concepts/apigatewayoverview.htm)
- [OCI Monitoring overview and alarm intervals](https://docs.oracle.com/en-us/iaas/Content/Monitoring/Concepts/monitoringoverview.htm)
- [OCI Monitoring alarm concepts](https://docs.oracle.com/en-us/iaas/Content/Monitoring/Concepts/monitoringoverview.htm#concepts__Alarms)
- [OCI Database Management service documentation](https://docs.oracle.com/en-us/iaas/database-management/home.htm)
- [Database Management metrics](https://docs.oracle.com/en-us/iaas/database-management/doc/database-management-metrics.html)
- [OCI Database Management policy details](https://docs.oracle.com/en-us/iaas/database-management/doc/policy-details-database-management.html)
- [OCI Logging Analytics overview](https://docs.oracle.com/en-us/iaas/logging-analytics/home.htm)
- [OCI Database Service Events](https://docs.oracle.com/en/cloud/paas/base-database/events/)
