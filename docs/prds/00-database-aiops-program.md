# Database-First OCI AIOps Program

This public-facing PRD defines the program boundary for a database-first OCI
AIOps capability. Exadata Database Service on Dedicated Infrastructure
(ExaDB-D) is the primary target. Base Database Service is a compatible target
where the same evidence, safety, and verification contracts are available.
The program turns operational evidence into a governed incident decision while
keeping production mutation behind explicit trust boundaries.

## Problem

Database incidents are often discovered through disconnected alarms, log
searches, application symptoms, and manual DBA investigation. The resulting
workflow is slow to correlate, difficult to audit, and prone to treating a
single symptom as a root cause. ExaDB-D operations add database, ASM, CRS,
cell, host, and application context that must be joined without promising
coverage that has not been tested for a specific deployment.

The program needs a durable path from signal to evidence, diagnosis, decision,
approval, action, verification, and problem learning. It must distinguish
read-only diagnosis from mutating recovery, preserve evidence during failure,
and avoid declaring recovery because an API call returned successfully.
The existing Oracle Autonomous Database (ADB) is the authoritative
transactional/control-state and outbox store; Object Storage holds immutable
large evidence/artifacts; Log Analytics holds searchable operational/audit
projections only; and Queue/Streaming remain transport only.

The repository currently demonstrates the local safety contract and dry-run
workflow. It does not yet provide live OCI evidence adapters, a production
ADB transactional/control-state and outbox adapter, separate deployed
Functions, or live remediation.

## Business value

The program is intended to compress the time from a database signal to a
trusted operator decision, reduce repetitive evidence gathering, and make
approved remediation measurable. Database-first coverage prioritizes the
incidents that most directly affect application availability and recovery:
listener failures, FRA and archiver pressure, SQL and wait degradation, and
Exadata cell, ASM, and CRS diagnosis.

Value is measured through faster detection and acknowledgment, shorter
resolution time, fewer false positives, more complete evidence packets, safer
approved actions, and lower recurrence. The objective is to augment DBAs,
SREs, and incident commanders, not to remove accountable operational review.

## Personas

| Persona | Need | Program outcome |
| --- | --- | --- |
| Oracle DBA | Understand database, listener, redo, wait, ASM, CRS, and cell evidence in one incident context. | A ranked diagnosis with source references, confidence, and safe next steps. |
| SRE or platform operator | Detect service impact and coordinate action across database, compute, and application layers. | A correlated incident timeline, bounded plan, approval state, and verification result. |
| Incident commander | Make a timely decision with a clear blast radius and accountable ownership. | A concise evidence packet and explicit escalation or approval request. |
| Application owner | Know whether database symptoms are affecting transactions and customer-facing objectives. | Business-impact context and recovery confirmation based on application and database telemetry. |
| Security and governance reviewer | Prevent unauthorized mutation, data leakage, and untracked policy changes. | Least-privilege controls, immutable decision evidence, single-use approvals, and auditability. |

## User journeys

These are the primary user journeys for the database-first program.

### Listener outage remediation

1. An OCI Database Service Event, Monitoring alarm, application error, or
   listener log signal identifies a client or SCAN listener issue.
2. The system correlates resource OCID, database identity, service
   registration, maintenance and user-action context, application errors, and
   listener or CRS evidence.
3. It distinguishes a listener outage from an unregistered service, network
   block, or database unavailability, then produces a bounded restart plan or
   read-only diagnostic plan.
4. The evaluator requires human approval for a restart in the initial program.
   After an approved action, verification requires listener status, service
   registration, a connection probe, falling application errors, and a cleared
   event when available.

### FRA/archiver prevention and recovery

1. An archiver-hang event, ORA-00257, archive-destination failure, or capacity
   signal opens or updates an incident.
2. Evidence collection examines FRA and file-system capacity, archive
   destinations, Data Guard transport, redo generation, database health, and
   recent changes.
3. The system recommends diagnosis and an approval-gated corrective plan; it
   does not infer that clearing files or changing database state is safe.
4. Resolution requires healthy archive destinations, advancing redo, declining
   backlog, and no new archiver errors throughout the stabilization window.

### SQL/wait diagnosis

1. A database performance signal identifies response-time degradation, a wait
   event, resource-limit pressure, or blocking impact.
2. The system gathers delta wait time, latency percentiles, active sessions,
   blocking chains, SQL and object context, workload class, and baseline
   deviation. A single wait name is insufficient for a change recommendation.
3. The system produces a read-only diagnostic bundle and a hypothesis with
   confidence, affected scope, and evidence references. Parameter, index, SQL
   plan, session, or storage changes require explicit review and approval.
4. Verification requires the wait-time rate and affected-session impact to
   return to baseline without moving the bottleneck to another critical wait.

### Exadata cell/ASM/CRS diagnosis and escalation

1. ExaDB-D database, ASM, CRS, cell, host, and application signals are
   correlated by target profile, resource identity, event time, and trace or
   incident context.
2. Log Analytics coverage is classified by source, entity, parser, freshness,
   and deployment coverage. Only deployment-tested sources and parsers are
   eligible for a production detection route.
3. The system assembles evidence for cell health, ASM disk groups, CRS
   resources, cluster membership, storage latency, and dependent database
   impact, then routes uncertainty to the DBA.
4. No cell, ASM, CRS, database, network, or security mutation is autonomous in
   this program. Any proposed action is allowlisted, scoped, approved, and
   followed by telemetry-based verification or escalation.

## Scope

### Architecture phases

The program is delivered through four architecture phases.

| Phase | Name | Outcome |
| --- | --- | --- |
| Phase 1 | Observability foundation | Collect and correlate OCI Monitoring, Logging and Log Analytics, APM, Database Management, Operations Insights, OCI Events, Resource Search, topology, and approved partner evidence. |
| Phase 2 | Detection and triggering | Route alarms, events, metrics, logs, and partner signals through OCI Events, Connector Hub, API Gateway, Streaming, the normalizer, and Queue work items with duplicate-safe handling. |
| Phase 3 | Autonomous agent loop | Execute the governed sequence normalize, correlate, detect, plan, evaluate, approve when required, execute, verify, and resolve, retry, roll back, or escalate. |
| Phase 4 | Incident and problem management | Publish an auditable incident timeline, evidence chain, RCA hypothesis, recurrence signature, and reviewed problem-management recommendation. |

### Target and compatibility

ExaDB-D is the primary target because the program must handle database service,
cluster, ASM, CRS, Exadata cell, host, and application context. Base Database
Service is compatible when its service APIs, Database Management coverage, log
sources, and verification probes satisfy the same contracts. Compatibility is
validated by capability and evidence matrix, not by assuming that every
ExaDB-D signal exists on Base Database Service.

The program covers database availability, performance, capacity, and selected
cross-layer signals. It includes listener failures, instance and database
health, archiver and FRA pressure, resource and process limits, blocking and
wait diagnostics, and Exadata infrastructure diagnosis. Operations Insights
may provide capacity and workload trends, but it is not an immediate outage
trigger; immediate incident detection requires an eligible event, alarm, log,
metric, or application signal with freshness and deployment coverage.

### Capability status taxonomy

Every capability is labeled with one status:

- **Implemented:** Executable in the local repository, with deterministic
  behavior and contract tests where applicable.
- **Deployment-ready:** Packaged or provisionable for integration testing,
  subject to environment configuration, least-privilege IAM, and live
  validation.
- **Target-only:** Defined by the reference architecture but not implemented
  or validated as a live OCI capability.

The current code is a local safety-contract/dry-run with injected conditional
state and repository ports. Live OCI adapters and the production ADB-backed
control plane are target-only. In particular, Queue command processing, ADB
transactional state and outbox adapters, Object Storage evidence persistence,
Log Analytics operational/audit projection adapters, live
Monitoring/APM/Database Management/Operations Insights queries, separate
Function identities, and live remediation remain target-only until their
integration and safety obligations are proven.

### Trust and autonomy boundary

The program supports A0 observe, A1 diagnose, A2 recommend, and A3
conditionally execute. A4 autonomy is explicitly disabled. No A4 autonomy is
part of this PRD. Database configuration changes, session termination,
instance recovery, listener restart, ASM or CRS changes, cell actions, network
or security changes, and uncertain blast-radius actions require explicit
approval in the initial implementation.

## Requirements

| ID | Requirement | Priority | Status boundary |
| --- | --- | --- | --- |
| PRD00-REQ-001 | Establish a database-first target model with ExaDB-D primary and Base Database Service compatibility, including explicit capability and deployment coverage checks. | P0 | Target contract; local profile behavior may be implemented. |
| PRD00-REQ-002 | Build Phase 1 observability foundation coverage for database health, listener, FRA and archiver, SQL and waits, ASM, CRS, cell, host, application, and topology evidence, classifying Log Analytics by source, entity, parser, freshness, and deployment coverage. | P0 | Live collectors target-only; local evidence contract implemented. |
| PRD00-REQ-003 | Build Phase 2 detection and triggering through OCI Events, Monitoring, Log Analytics, Connector Hub, API Gateway, Streaming, the event normalizer, and Queue, preserving source identity, correlation, delivery idempotency, and notification fallback. Delivery idempotency and the transactional outbox are authoritative in ADB; Streaming and Queue are transport only, and Log Analytics is a searchable operational projection only. | P0 | Local structural normalization, bounded content redaction, correlation, and scoped delivery replay contracts are implemented; authenticated OCI delivery, ADB, Queue, Connector, Log Analytics projection, and notification routes are target-only. |
| PRD00-REQ-004 | Implement the Phase 3 workflow contract with ADB-authoritative conditional checkpoints, leases, fencing generations, bounded retries, state transitions, approval gates, and separate database and compute executor trust boundaries. | P0 | Local conditional checkpoints, leases, monotonic fencing, restart reconstruction, and approval resume are implemented behind injected ports; the production ADB adapter and separate deployed identities are target-only. |
| PRD00-REQ-005 | Support the four primary user journeys with evidence-driven diagnosis, bounded plans, confidence and blast-radius rationale, and no recommendation based on a single wait name or unclassified log signal. | P0 | Deterministic local signals implemented; live evidence adapters target-only. |
| PRD00-REQ-006 | Require policy evaluation and resource-bound, expiring, single-use approval for every mutating action, enforce executor allowlists independently, keep A4 autonomy disabled, and atomically consume nonce/execution-marker state in ADB before execution. | P0 | Raw local HMAC grants, exact detached bindings, typed parameters, independent executor allowlists, and atomic nonce/execution-marker consumption are implemented; authenticated DBA identity, managed signing, the production ADB replay adapter, and deployed IAM are target-only. |
| PRD00-REQ-007 | Require post-action verification and rollback or escalation behavior for every approved action against the bound required evidence profile, with incident-specific stabilization evidence and no success inferred from an accepted API request. Stale, missing, or unclassified required evidence is inconclusive; unavailable optional enrichment is recorded but does not block an otherwise satisfied profile. | P0 | Canonical local profiles for compute scaling, listener restart, and archiver remediation enforce independent, fresh, scope-bound evidence over 300 seconds; live telemetry, mutation, reconciliation, and rollback adapters are target-only. |
| PRD00-REQ-008 | Protect trust boundaries and privacy through least-privilege IAM, Vault-backed secrets, immutable private Object Storage for large evidence, authoritative evidence references/digests in ADB, redacted Log Analytics operational/audit projections, controlled retention, audit linkage, and exclusion of raw SQL, diagnostic bundles, credentials, and secrets from normal notifications. | P0 | Shared recursive key/content/credential redaction, pointer-only persistence, and bounded payloads are implemented locally; authenticated partner provenance and live Vault/IAM/ADB/Object Storage/Log Analytics controls are target-only. |
| PRD00-REQ-009 | Define test obligations for unit, contract, integration, resilience, security, and critical end-to-end validation, including duplicate delivery, poison messages, throttling, approval expiry, partial execution, uncertain verification, and ExaDB-D/Base Database compatibility. | P0 | Local tests cover the safety workflow; live integration and E2E tests target-only. |
| PRD00-REQ-010 | Produce Phase 4 incident and problem-management records with stable identifiers, evidence and decision timelines, RCA hypotheses, recurrence signatures, KPI measurements, and reviewed feedback proposals that cannot self-promote. ADB is authoritative for records and lifecycle, Object Storage holds immutable large artifacts, and Log Analytics holds searchable operational/audit projections. | P1 | Local incident-timeline, strict ProblemRecord/repository-port, lifecycle, forecast, and feedback-promotion contracts are implemented; production ADB persistence, Object Storage artifacts, Log Analytics publication, KPI feeds, and curator adapters are target-only. |

## Interfaces

This program names seven logical contracts. Field-level schemas, versioning,
ownership, compatibility rules, and conformance tests belong to the owning
implementation PRDs; this program defines only their role and trust boundary.

| ID | Logical contract | Role and boundary |
| --- | --- | --- |
| LC-01 | `DatabaseTargetProfile` | Describes a database target, service type, identity, compartment, topology, ownership, capabilities, maintenance context, and deployment-tested coverage. It is the compatibility anchor for ExaDB-D and Base Database Service. |
| LC-02 | `EvidenceBundle` | Carries immutable references to correlated metrics, logs, traces, SQL, waits, topology, source metadata, freshness, and collection confidence. It must not expose sensitive payloads in ordinary notifications. |
| LC-03 | `LogDetectionEvent` | Represents an eligible normalized log or signal detection with source, entity, parser, freshness, deployment coverage, correlation, severity, and detection rationale. Unclassified or stale evidence cannot trigger mutation. |
| LC-04 | `RemediationPlan` | Describes a versioned, allowlisted action or diagnostic plan, expected outcome, scope, blast radius, risk, policy context, rollback strategy, and required approval. The planner cannot authorize or execute its own plan. |
| LC-05 | `ApprovalGrant` | Binds an approval to the incident, plan digest, action, resource, policy version, approver, nonce, and expiry. It is authenticated, single-use, replay-resistant, and insufficient without executor-side authorization checks. |
| LC-06 | `VerificationResult` | Records pre-action and post-action observations, stabilization window, required checks, outcome, uncertainty, rollback recommendation, and escalation state. A successful API response is not a verification result. |
| LC-07 | `ProblemRecord` | Captures the incident timeline, RCA hypothesis, confidence, supporting evidence, recurrence signature, ownership, corrective recommendation, and review state. Feedback can propose changes but cannot promote policy or code automatically. |

The target routing interfaces are OCI alarms, events, logs, metrics, and partner
signals to OCI Events, Connector Hub, or API Gateway; OCI Streaming as a
retention-bounded transport and replay stream; OCI Functions as stateless
processing units; and OCI Queue as the work-delivery, retry, and dead-letter
channel. The existing Oracle Autonomous Database (ADB) is the sole
transactional authority for workflow state and the outbox. Object Storage holds
immutable large evidence and artifacts whose references and digests are stored
in ADB. Log Analytics receives searchable operational and audit-event
projections only. Notifications, OIC, or controlled webhooks remain supervisory
publication paths. At-least-once delivery is expected, so each transition must
be idempotent through an ADB conditional transaction.

## Failure modes

| Failure mode | Required behavior |
| --- | --- |
| Duplicate event or command | Return the existing ADB-authoritative incident or checkpoint by idempotency key and prevent duplicate side effects. |
| Function timeout or worker crash | Let Queue visibility or the ADB lease expire, then resume from the last ADB conditional checkpoint with bounded retries. |
| Poison message or schema failure | Reject safely, retain the source reference, move to a dead-letter path after the configured delivery count, and notify an operator. |
| OCI throttling or transient dependency failure | Use bounded exponential backoff with jitter, preserve the command, and open a circuit breaker when required. |
| Required evidence is missing, stale, or unclassified | Do not trigger mutation; mark the bound profile incomplete or stale and escalate for collection or operator review. Record unavailable optional enrichment without blocking an otherwise satisfied required-evidence profile. |
| Approval timeout, replay, or scope mismatch | Reject the grant, expire the plan, and require re-evaluation; never reuse an approval. |
| Partial or ambiguous action | Read actual resource state, run an idempotent compensating action only when defined and approved, then verify or escalate to a DBA. |
| Verifier uncertainty | Keep the incident unresolved and escalate; never infer recovery from an API response or missing required telemetry. An optional enrichment gap alone is not verifier uncertainty. |
| Streaming, Queue, or workflow backlog | Alarm on age, depth, stale checkpoints, and DLQ growth through the independent watchdog and Notifications path. |
| AIOps control-plane outage | Preserve the source evidence and use the independent operator notification and runbook path without depending on the failed loop. |
| Privacy or trust-boundary violation | Fail closed, prevent publication of sensitive data, record an audit-safe error, and require security review before resume. |

## Acceptance criteria

| ID | Acceptance criterion | Observable evidence |
| --- | --- | --- |
| PRD00-AC-001 | ExaDB-D is documented and tested as the primary target, and Base Database Service compatibility is represented by an explicit capability matrix rather than an assumed equivalence. | Target profile examples, compatibility checks, and a reviewable matrix. |
| PRD00-AC-002 | Phase 1 evidence coverage identifies source, entity, parser, freshness, and deployment coverage for the four primary journeys, and Operations Insights is not used as an immediate outage trigger. | Evidence catalog and negative trigger tests. |
| PRD00-AC-003 | Phase 2 routing preserves provider event identity, stable incident correlation, ADB-authoritative delivery idempotency and transactional outbox state, source payload references, transport-only Queue/Streaming behavior, non-authoritative Log Analytics projections, and an independent notification fallback. | Route contract tests and duplicate-delivery evidence. |
| PRD00-AC-004 | Phase 3 state transitions are conditionally committed and resumable in ADB, with bounded leases and retries, and database and compute mutation permissions are separated. | State-machine, restart, lease, ADB transaction, and IAM boundary tests. |
| PRD00-AC-005 | Listener outage, FRA or archiver pressure, SQL or wait diagnosis, and Exadata cell, ASM, or CRS diagnosis each produce an evidence-backed diagnosis and bounded next step. | Four journey fixtures, diagnostic evidence manifests, and rationale. |
| PRD00-AC-006 | Every mutating plan is denied, held, or explicitly approved; executor-side allowlists, scope, expiry, and single-use authorization are enforced; A4 autonomy remains disabled. | Negative authorization, replay, expiry, and A4-disabled tests. |
| PRD00-AC-007 | An action cannot reach resolved without every source required by the bound evidence profile passing across the configured stabilization window. Missing required evidence and ambiguous outcomes route to rollback or escalation; unavailable optional enrichment remains visible but does not block an otherwise satisfied profile. | Verification and failure-injection tests with required-source failures and optional-enrichment gaps. |
| PRD00-AC-008 | Sensitive evidence is private and referenced by controlled location, while normal logs and notifications exclude raw SQL, diagnostic bundles, credentials, and secrets. | Secret scan, redaction tests, retention and access review. |
| PRD00-AC-009 | Unit, contract, integration, resilience, security, and critical end-to-end tests cover duplicate delivery, poison messages, throttling, approval expiry, partial execution, uncertain verification, and both database target classes. | Test plan, test results, and compatibility evidence. |
| PRD00-AC-010 | Each terminal workflow emits a stable incident record and problem-management recommendation with evidence, decision history, RCA confidence, recurrence signature, and measurable KPI fields; feedback remains review-gated. | Incident and problem record fixtures plus publication and promotion-control tests. |

## Dependencies

- ExaDB-D target access, representative database topology, maintenance context,
  ownership metadata, and deployment-tested log and metric coverage.
- Base Database Service environments for compatibility validation where the
  applicable service and Database Management capabilities exist.
- Database Management Full capability for health, sessions, waits, SQL
  diagnostics, and service-specific evidence; partial capability must be
  surfaced as an evidence gap rather than treated as healthy.
- Log Analytics source, entity, parser, freshness, and deployment coverage
  validation for database, ASM, CRS, cell, host, and application logs.
- OCI Monitoring, Events, Connector Hub, Streaming and Queue transport,
  Functions, the existing Oracle Autonomous Database (ADB) for authoritative
  transactional/control state and outbox, Object Storage for immutable large
  evidence/artifacts, Log Analytics for searchable operational/audit
  projections, Notifications, API Gateway or OIC, Resource Search, Audit, IAM
  dynamic groups, and Vault.
- Approved runbooks, policy versions, action allowlists, rollback definitions,
  stabilization windows, service objectives, and on-call escalation paths.
- Test environments and fixtures that can exercise duplicate delivery,
  dependency failures, approval misuse, partial actions, and uncertain
  verification without risking production workloads.

## Success metrics

Targets below are initial program goals. Baselines are established before a
live pilot and are reported separately for ExaDB-D and Base Database Service.

| KPI | Definition and initial goal |
| --- | --- |
| MTTD | Time from eligible source occurrence to a correlated incident; improve p50 and p95 against the pre-program baseline. |
| MTTA | Time from incident creation to accountable operator acknowledgment; improve p50 and p95 without suppressing uncertain incidents. |
| MTTR | Time from incident creation to verified recovery or controlled escalation; reduce for covered journeys while excluding unresolved dry runs from recovery claims. |
| False-positive rate | Percentage of detections rejected as non-actionable after correlation; reduce while preserving sensitivity to availability and safety signals. |
| Evidence completeness | Percentage of required evidence fields and references present for the journey; target at least 95 percent for covered production detections. |
| Collector freshness | Percentage of required collectors meeting the configured data-delay objective; target at least 95 percent during the measurement window. |
| Remediation success | Percentage of approved actions followed by verified recovery without rollback or recurrence in the defined window; report by action and target class. |
| Recurrence reduction | Reduction in repeated incident signatures after an accepted problem-management change; compare with a baseline window. |
| Approved-action coverage | Percentage of mutating actions linked to a policy decision, approval where required, executor identity, scope, and post-action evidence; target 100 percent. |

## Out of scope

- A4 autonomous execution, self-authorizing agents, or unsupervised database,
  ASM, CRS, cell, network, security, or session-mutating actions.
- A general-purpose SQL tuning, index design, parameter tuning, or schema
  change engine based on a single wait event or model suggestion.
- A promise of universal Exadata log collection; coverage must be deployment
  tested by source, entity, parser, freshness, and deployment coverage.
- Replacing DBAs, SREs, incident commanders, service desks, or change control.
- Direct editing of production policy, runbooks, code, or detector definitions
  from the feedback loop without review and versioning.
- Treating Operations Insights trends or SQL Insights periodic data as an
  immediate outage trigger when its collection interval cannot support that
  decision.
- A production SLA claim for the local dry-run implementation or a claim that
  the current combined demo Function is the final twelve-function deployment.

## References

### Official Oracle documentation

- [Oracle Functions: Integrating Functions with OCI services](https://docs.oracle.com/en-us/iaas/Content/Functions/Tasks/functionsintegratingwithother.htm)
- [OCI Queue: Overview](https://docs.oracle.com/en-us/iaas/Content/queue/overview.htm)
- [OCI Events: Overview](https://docs.oracle.com/en-us/iaas/Content/Events/Concepts/eventsoverview.htm)
- [Oracle Base Database Service: Service documentation](https://docs.oracle.com/en-us/iaas/base-database/index.html)
- [OCI Database Management: Service documentation](https://docs.oracle.com/en-us/iaas/database-management/home.htm)
- [OCI Logging Analytics: Service documentation](https://docs.oracle.com/en-us/iaas/logging-analytics/home.htm)
- [OCI Database Service Events: Event reference](https://docs.oracle.com/en/cloud/paas/base-database/events/)
- [OCI Connector Hub: Overview](https://docs.oracle.com/en-us/iaas/Content/connector-hub/overview.htm)
- [OCI Streaming: Overview](https://docs.oracle.com/en-us/iaas/Content/Streaming/Concepts/streamingoverview.htm)

### Local program documents

- [Reference architecture](../ARCHITECTURE.md)
- [OCI Functions catalog](../FUNCTION-CATALOG.md)
- [Database and Compute signal catalog](../SIGNAL-CATALOG.md)
- [Operational runbook](../RUNBOOK.md)
- [Source alignment](../SOURCE-ALIGNMENT.md)
