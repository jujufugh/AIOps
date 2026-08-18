# OCI AIOps Framework Reference Architecture

> **Scope:** This document defines the target OCI control plane. The repository
> currently implements the local normalization, classification, planning,
> tri-state evaluation, signed approval contract, executor allowlists, replay
> guard, verification interface, and a bounded forecast-to-problem composition
> path. ADB/Queue/Object Storage persistence, Log Analytics projections, live
> OCI evidence queries,
> separate Functions, and live remediation remain reference-design work. See
> the [local implementation audit](IMPLEMENTATION-AUDIT.md) for the detailed
> delivery boundary.

The OCI AIOps Framework is an autonomous operations control plane for an
instrumented OCI workload. It turns correlated operational evidence into a
governed incident decision: detect, enrich, plan, evaluate, approve, execute,
verify, and learn.

The demo assumes the workload emits the same correlation primitives used by
the OCTO observability reference platform: resource OCIDs, W3C trace context,
OCI APM trace and span identifiers, structured logs, Monitoring dimensions,
database identity, and event timestamps.

## Architecture goals

- Detect availability, performance, capacity, and security incidents from
  metrics, logs, events, traces, SQL data, and topology context.
- Automate evidence collection and low-risk diagnostics.
- Require explicit policy evaluation before every remediation.
- Keep mutating Database and Compute actions behind narrow IAM boundaries.
- Resume safely after duplicate delivery, function failure, timeout, or
  control-plane restart.
- Verify outcomes from telemetry rather than assuming that an API call fixed
  the problem.
- Preserve an auditable incident timeline and RCA evidence chain.

## Architectural decisions

### API Gateway is not the workflow engine

API Gateway provides authenticated ingress for third-party events and human
approval callbacks. It does not hold durable workflow state or coordinate the
agent loop.

### Streaming and Queue have different responsibilities

OCI Streaming is a retention-bound transport and replay stream used for
decoupling, fan-out, and third-party telemetry exchange. OCI Queue is the work
delivery channel used for independently processed workflow commands,
visibility timeouts, retries, and dead-letter handling. Neither service is the
transactional authority for workflow state.

Connector Hub reads Streaming or Queue sources and invokes OCI Functions. Its
delivery model is at least once, so every function must be idempotent.

### Durable state is external to OCI Functions

OCI Functions are stateless compute units. An existing, separately governed
Oracle Autonomous Database (ADB) is the sole authoritative store for mutable
control state: incident and workflow state, idempotency results, policy and
plan versions, approvals and nonce consumption, leases and fencing generations,
action records, lifecycle versions, and the transactional outbox.

Object Storage keeps immutable, content-addressed evidence bytes such as raw
payloads, diagnostic bundles, verification proof, and RCA attachments. ADB
stores each object's digest, locator, ownership, and retention metadata. Log
Analytics stores searchable, redacted operational and audit projections after
the ADB transaction commits; it is never consulted as the authority for a
lease, idempotency result, approval, outbox status, or current lifecycle state.
Queue and Streaming publish or deliver work only after that authoritative
commit.

The reference Terraform attaches to ADB by OCID and does not provision a
database or receive administrator credentials. The versioned SQL migration in
`infra/adb/migrations/` owns the control-state schema. Live ADB, Object Storage,
and Log Analytics runtime adapters remain target-only.

### Execution is separated by trust boundary

Compute and Database remediation use different functions, dynamic groups, and
IAM policies. The planner and evaluator never receive permission to mutate a
workload. An evaluator decision is data, not authorization; the executor must
enforce its own action allowlist, resource scope, approval token, and expiry.

### Verification is mandatory

An accepted API request or successful function invocation is not evidence of
recovery. The workflow remains unresolved until the verifier observes the
expected metric, log, trace, database, and application-health conditions for a
configured stabilization window.

## Logical phases

### Phase 1: Observability foundation

The collector layer gathers and correlates:

- OCI Monitoring metrics and alarms
- OCI Logging and Logging Analytics records
- OCI Application Performance Monitoring traces and service context
- OCI Database Management health, sessions, waits, and SQL diagnostics
- OCI Operations Insights capacity and workload trends
- OCI Database Service Events and other OCI Events
- Resource Search, tags, compartments, ownership, and topology
- Third-party observability and security events

The [signal catalog](SIGNAL-CATALOG.md) defines the initial Database and
Compute coverage.

### Phase 2: Detection and triggering

The durable routing pattern is:

```text
OCI alarms, events, logs, metrics, and partner signals
  -> OCI Events / Connector Hub / API Gateway
  -> OCI Streaming bounded-retention transport/replay stream
  -> Connector Hub
  -> event-normalizer Function
  -> OCI Queue work item
```

Notifications remain a parallel supervisory path for Slack, email, service
desk, and webhook delivery.

### Phase 3: Autonomous agent loop

```text
normalize -> correlate -> detect -> plan -> evaluate
          -> approve when required -> execute -> verify
          -> resolve, retry, roll back, or escalate
```

Each transition commits its conditional checkpoint and an outbox row in one
ADB transaction. A separate publisher then sends the next Queue command and
searchable Log Analytics projection without making either destination the
state authority. The [OCI Functions catalog](FUNCTION-CATALOG.md) defines
ownership, service connections, IAM boundaries, and failure behavior.

### Phase 4: Incident and problem management

Every workflow produces:

- a stable incident ID and correlation ID
- a timestamped evidence and decision timeline
- the proposed plan, policy version, approval, and executing identity
- pre-action and post-action telemetry
- a root-cause hypothesis with confidence and supporting evidence
- a problem-management recommendation and recurrence signature

Feedback can propose new detections, runbooks, or policy changes. It cannot
promote those changes into production policy without review and versioning.

The executable local PRD05 slice accepts only purpose-authenticated and
ledger-committed forecast, policy-bound independent corroboration, and closed
incident-occurrence artifacts. The tested policy uses Database Management
history as the corroborating source; the pipeline does not hard-code that
adapter. It verifies freshness, exact database scope, threshold coherence,
impact alignment, and recurrence before creating one immutable candidate
`ProblemRecord`. Stable semantic replay returns the current reviewed lifecycle
version without downgrading it. This path is non-incident and has no
remediation or execution authority. Live Operations Insights, Database
Management history, SQL Insights, actionable-insight, AWR Hub, and ADDM
Spotlight adapters remain target-only.

## Event and command contracts

All ingress adapters normalize signals into this logical envelope:

```json
{
  "schemaVersion": "1.0",
  "eventId": "provider event or alarm identifier",
  "correlationId": "stable incident correlation identifier",
  "idempotencyKey": "source/resource/signal/time-window digest",
  "occurredAt": "RFC3339 timestamp",
  "source": "oci-events | monitoring | log-analytics | partner",
  "signalType": "availability | performance | capacity | security",
  "resource": {
    "id": "resource OCID",
    "type": "database | compute | application",
    "compartmentId": "compartment OCID"
  },
  "severity": "critical | error | warning | info",
  "traceContext": {},
  "payloadRef": "object://evidence/sha256:<64 lowercase hex characters>"
}
```

`payloadRef` is pointer-only: inline payloads are prohibited. The reference
must be an immutable, content-addressed `object://evidence/sha256:<digest>`
locator. The PRD03 v1.1 database extension adds `ingestedAt`, `tenancyId`,
`producer`, `sourceQueryOrRule`, database identity, signature, dimensions,
state, and suppression context. `tenancyId` and `producer` are mandatory
trust bindings for events that enter correlation or automation. A base v1.0
event remains parseable for compatibility but is not automation-eligible
without the complete authenticated extension. A v1.0 payload must contain
either none or all of that extension; partial extensions fail closed. The
authenticated delivery adapter also supplies a non-empty provider delivery
identity outside the payload. Local replay protection binds that trusted
identity to tenancy, producer, resource, compartment, and source, and rejects
the same delivery identity if it is later paired with different canonical
event content.

For the implemented listener-diagnosis slice, `listenerName` and `serviceName`
are required together in the normalized dimensions. The selected pair must
match the registered target profile, evidence contracts, bundle provenance,
and every evidence row. It is also part of incident correlation and diagnosis
replay scope so two listeners or services cannot share an automation result.
Bundle provenance and every row additionally bind the exact trigger event ID
and canonical event digest. The local bound plan permits only the exact
lowercase `read` capability and one collector identity plus immutable IAM
evidence reference across the bundle. These are attested local policy claims,
not live OCI principal or IAM verification.

Workflow commands add `incidentId`, `step`, `attempt`, `policyVersion`,
`expectedStateVersion`, and `expiresAt`. Consumers use conditional ADB state
updates so a redelivered command cannot execute an action twice.

For OCI Monitoring, `dedupeKey` identifies the alarm or metric stream, not one
delivery. The adapter therefore derives a trusted provider delivery identity
from immutable provider metadata such as the alarm message timestamp.
Incident correlation uses the stable alarm/resource identity so
`OK_TO_FIRING`, repeated firing, and `FIRING_TO_OK` remain distinct deliveries
in one incident timeline. The payload's `idempotencyKey` remains a validated
event attribute, but it is not accepted as the authority for provider-delivery
replay.

## Workflow state machine

```text
RECEIVED -> ENRICHING -> DETECTED -> PLANNED -> EVALUATED
         -> PENDING_APPROVAL -> APPROVED -> EXECUTING
         -> VERIFYING -> RESOLVED

Terminal alternatives: REJECTED, ESCALATED, FAILED, DEAD_LETTERED
```

Only the state owner for a step may advance it. Invalid transitions are
recorded and rejected. Approval tokens are single-use, bound to the incident,
plan digest, action, resource, policy version, and expiry.

`PENDING_APPROVAL` is the one canonical persisted workflow state and evaluator
decision. The local executor's lowercase `awaiting_approval` value is only a
non-authoritative result label and maps to `PENDING_APPROVAL`; it is not a
second database lifecycle state.

## Resilience model

| Failure | Framework behavior |
| --- | --- |
| Duplicate event | Return the existing incident and checkpoint by idempotency key. |
| Function timeout | Queue visibility expires; retry resumes from the last checkpoint. |
| Poison message | Move to the DLQ after the configured delivery count and notify an operator. |
| OCI API throttling | Apply bounded exponential backoff with jitter and retain the command. |
| Dependency outage | Open the circuit breaker, preserve evidence, and defer or escalate. |
| Approval timeout | Expire the plan; require re-evaluation before another execution attempt. |
| Partial execution | Read actual resource state, run an idempotent compensating action when defined, then verify. |
| Verifier uncertainty | Keep the incident unresolved and escalate; never infer success. |
| Streaming or Queue backlog | The control-plane watchdog alarms on age, depth, and DLQ growth. |
| AIOps control-plane failure | Use a separate Notifications path and operator runbook that does not depend on the failed agent loop. |

The target service objectives for an OCI deployment are:

- 99.9 percent control-plane availability target
- no acknowledged event loss within configured retention
- duplicate-safe processing for every workflow transition
- detection-to-triage latency measured at p50, p95, and p99
- 100 percent of mutating actions linked to a policy decision and identity
- 100 percent of completed remediations backed by post-action evidence

## Autonomy policy

| Level | Example | Default demo behavior |
| --- | --- | --- |
| A0 Observe | Correlate signals and summarize impact | Automatic |
| A1 Diagnose | Collect TFA, ADR, SQL, wait, trace, and host evidence | Automatic and read-only |
| A2 Recommend | Generate a bounded remediation plan | Automatic, evaluator required |
| A3 Conditionally execute | Scale an approved stateless pool or restart a listener | Human approval in the demo |
| A4 Autonomous execute | Execute a pre-approved low-risk action within fixed limits | Disabled until live verification and rollback are proven |

Database configuration changes, session termination, instance recovery,
network or security policy changes, and uncertain blast-radius actions always
require explicit approval in the initial implementation.

The local approval contract uses an HMAC signature only to exercise binding,
expiry, and replay semantics. Approval resume reconstructs the governed plan
from its bounded checkpoint and re-validates the configured secret, clock,
approver/key allowlists, request bindings, and replay store before any lease
extension. The execution gate then re-verifies the raw signed grant, compares
the detached execution request, and atomically consumes both its nonce and a
nonce-independent incident/plan/action/resource/generation marker. Approval
fields on a serialized decision are never authority. A deployed callback must
authenticate the human through API Gateway or OIC, load signing material from
Vault or KMS, and provide an authenticated conditional ADB replay adapter.

## Third-party integration

Datadog, Dynatrace, New Relic, SIEM, and SOAR platforms can publish normalized
events through API Gateway or Kafka-compatible Streaming endpoints. OCI can
export enriched events, decisions, and incident status through Streaming,
Connector Hub, Notifications, OIC, or a controlled webhook adapter. Partner
payloads never bypass normalization, policy evaluation, or executor controls.

## Source alignment

- [OCI AI Ops framework for Cloud Operation Autonomous Resilience](https://royce-fu.com/blog/oci-ai-ops-framework-for-cloud-operation-autonomous-resilience/)
- [OCI Database Service Events](https://docs.oracle.com/en/cloud/paas/base-database/events/)
- [Invoking OCI Functions from OCI services](https://docs.oracle.com/en-us/iaas/Content/Functions/Tasks/functionsintegratingwithother.htm)
- [OCI Connector Hub](https://docs.oracle.com/en-us/iaas/Content/connector-hub/overview.htm)
- [OCI Queue](https://docs.oracle.com/en-us/iaas/Content/queue/overview.htm)
- [Database-first OCI AIOps PRD program](prds/README.md)
- [ADB-centered persistence decision](adr/0001-adb-centered-persistence.md)
- [OCTO observability reference platform](https://github.com/adibirzu/octo-observability-demo)
