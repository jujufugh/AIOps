# Database-First OCI AIOps PRD Program

This index defines the product requirements program for a database-first OCI
AIOps demonstration. Exadata Database Service on Dedicated Infrastructure
(ExaDB-D) is the primary showcase. Base Database Service compatibility is
required wherever the same signal, evidence, governance, and verification
contracts are available. ExaCC, on-premises Exadata, Autonomous Database, and
multicloud database services are future extensions.

The repository currently implements a local dry-run safety contract. Live OCI
Database Management, Operations Insights, Log Analytics, durable workflow,
and remediation adapters remain deployment work. The PRDs specify those target
capabilities without presenting them as running production features.

## Program documents

Read the PRDs in dependency order:

1. [Database AIOps program](00-database-aiops-program.md) defines the business
   problem, personas, value, phases, delivery gates, and program measures.
2. [Database signal and evidence fabric](01-database-signal-and-evidence-fabric.md)
   defines target identity, ExaDB-D topology, Database Management metrics,
   evidence freshness, capability gates, and predictive enrichment.
3. [Exadata log intelligence and detection](02-exadata-log-intelligence-and-detection.md)
   defines deployment coverage gates for Log Analytics, deterministic and
   scheduled detection, transport routing, ADB-authoritative receipt/outbox
   state, and normalized log events.
4. [Database incident detection and diagnosis](03-database-incident-detection-and-diagnosis.md)
   defines normalization, deduplication, suppression, multi-signal
   correlation, confidence, EvidenceBundles, and bounded AI reasoning.
5. [Governed remediation and continuous verification](04-governed-remediation-and-continuous-verification.md)
   defines planning, policy evaluation, signed DBA approval, allowlisted
   execution, rollback, and independent recovery verification.
6. [Predictive reliability and problem management](05-predictive-reliability-and-problem-management.md)
   defines forecasts, recurrence, RCA, ProblemRecords, prevention, and
   review-gated operational learning.

The PRDs are grounded in the repository's [reference architecture](../ARCHITECTURE.md),
[Functions catalog](../FUNCTION-CATALOG.md), [signal catalog](../SIGNAL-CATALOG.md),
[source alignment](../SOURCE-ALIGNMENT.md), and [runbook](../RUNBOOK.md).

## Dependency model

```mermaid
flowchart LR
    P00["PRD 00<br/>Program"] --> P01["PRD 01<br/>Signal and evidence fabric"]
    P01 --> P02["PRD 02<br/>Log intelligence"]
    P01 --> P03["PRD 03<br/>Detection and diagnosis"]
    P02 --> P03
    P03 --> P04["PRD 04<br/>Governed remediation"]
    P01 --> P05["PRD 05<br/>Predictive reliability"]
    P03 --> P05
    P04 --> P05
```

The architecture remains organized as Phase 1 observability foundation,
Phase 2 detection and triggering, Phase 3 autonomous agent loop, and Phase 4
incident and problem management.

## Implementation status

| Status | Meaning in this program |
| --- | --- |
| `implemented` | Executable local behavior exists and is covered by repository tests. The label applies only to the stated local behavior; it does not imply conformance with the distributed production safety contract. |
| `deployment-ready` | A bounded OCI integration contract and validation gate are documented, but an environment-specific deployment must still prove IAM, topology, service limits, failure behavior, and end-to-end evidence. This status does not mean deployed. |
| `target-only` | The capability is a future live OCI implementation. It is not available from the current local demo. |

Live mutating remediation remains disabled. Every future mutation requires an
allowlisted action, separate executor identity, signed and scoped DBA approval,
durable idempotency, rollback or compensation, and independent post-action
evidence sustained for at least five minutes.

The local contracts now cover scoped conditional replay, fencing and restart
reconstruction; recursive content redaction; typed bounded remediation plans;
raw signed-grant verification with atomic nonce/execution consumption; trusted
event-age policy; canonical independent 300-second verification profiles; and
purpose-authenticated forecast, corroboration, and recurrence composition into
immutable candidate ProblemRecords with lifecycle-safe semantic replay. Live
enablement is still blocked by missing production approval and source identity,
managed signing, authenticated Queue and ADB state/outbox adapters, live telemetry and
historical-analysis providers, separate Function/IAM/egress boundaries, tested
mutation and rollback adapters, an activated repository-root CI workflow, and
a hash-locked Function dependency/image closure. Setting `dry_run=False`
remains a simulated status rather than a live OCI execution path.

## Storage and delivery authority

The production target uses the existing Oracle Autonomous Database (ADB) as
the sole authoritative transactional and control-state store. Incidents,
workflow checkpoints, idempotency results, leases and fencing generations,
plans, policies, approvals, nonce and execution-marker consumption,
reconciliation state, lifecycle records, and the transactional outbox commit in
ADB. A state transition and its outbox entry must commit atomically before any
downstream publication.

Object Storage holds immutable, versioned large evidence and artifacts such as
raw payloads, diagnostic packages, traces, and RCA attachments. ADB stores the
authoritative reference, digest, ownership, access classification, and
retention metadata for each object; Object Storage does not own workflow state.

Log Analytics receives searchable operational and audit-event projections. It
is evidence and an operator-search surface, not authority for current state,
idempotency, leases, fencing, approval, nonce consumption, execution, or
problem lifecycle. Queue and Streaming are transport-only services for work
delivery, retry, dead-letter handling, fan-out, and bounded replay; neither is a
transactional state store. Live ADB, Object Storage, Log Analytics, Queue, and
Streaming adapters remain target-only until deployment and integration tests
prove these boundaries.

## Primary user journeys

| Journey | Product outcome |
| --- | --- |
| Listener outage remediation | Correlate listener, service registration, database, CRS, and application evidence; execute only one approved bounded recovery action; verify service connectivity and application recovery. |
| FRA/archiver prevention and recovery | Detect ORA-00257, archive-destination, redo, and capacity risk; propose a bounded DBA-reviewed response; verify archive progress and absence of continuing errors. |
| SQL/wait diagnosis | Correlate DB time, waits, blockers, limits, SQL, workload, and historical context; produce a read-only hypothesis and evidence bundle rather than changing SQL or database state. |
| Exadata cell/ASM/CRS diagnosis and escalation | Join deployment-tested database, cluster, storage-cell, host, and application evidence; make coverage gaps explicit and escalate uncertainty without unsafe infrastructure mutation. |

## Logical contracts

These are the owning logical product contracts for the PRD program. Their
bounded local schemas and policy ports are executable where the implementation
status says `implemented`; live OCI Queue/Streaming transport, identity, ADB
state/outbox, Object Storage artifact, Log Analytics projection, and mutation
adapters remain separate deployment work.

| Contract | Name | Owning PRD | Purpose |
| --- | --- | --- | --- |
| LC-01 | `DatabaseTargetProfile` | PRD01 | Region-scoped database identity, topology, ownership, service objectives, entitlements, source coverage, and freshness policy. |
| LC-02 | `EvidenceBundle` | PRD01, refined by PRD03 | Immutable, versioned, redacted evidence manifest with provenance, timestamps, sufficiency, conflicts, and controlled raw-evidence references. |
| LC-03 | `LogDetectionEvent` | PRD02 | Normalized Log Analytics detection metadata including entity, source, rule or query version, event time, ingestion time, signature, dimensions, and immutable evidence reference; no raw log body. |
| LC-04 | `RemediationPlan` | PRD04 | Versioned proposed action with exact parameters, target, preconditions, expected result, blast radius, timeout, compensation, policy, and digest. |
| LC-05 | `ApprovalGrant` | PRD04 | Signed, scoped, expiring, single-use DBA authorization bound to one incident, plan, action, parameter set, resource, policy, approver, and nonce. |
| LC-06 | `VerificationResult` | PRD04 | Independent post-action observations, freshness, stabilization result, and resolved, failed, or inconclusive decision. |
| LC-07 | `ProblemRecord` | PRD05 | Durable versioned recurrence, RCA, counterevidence, ownership, prevention, lifecycle, and verification record. |

Every logical contract carries a `major.minor` schema version as
`schemaVersion` or `schema_version`, according to that contract's naming
convention. Adding an optional field or a value to an explicitly extensible
domain requires a minor version; removing or renaming a field, making an
optional field required, or narrowing an allowed value domain requires a major
version. Consumers reject unsupported major versions, record the consumed
version, and preserve unknown optional fields when relaying a contract. An
unknown value added within a supported major version is retained but remains
non-actionable until the consumer supports it. Instance revision fields such as
`ProblemRecord.recordVersion` do not replace the schema version. For signed or
digested contracts, the schema version and compatibility metadata are inside
the canonicalized input.

## Traceability matrix

| Requirement | Architecture phase | OCI service | Journey | Acceptance test | Owning PRD |
| --- | --- | --- | --- | --- | --- |
| PRD00-REQ-001 | Phase 1 | Database Management, Resource Search | All primary journeys | PRD00-AC-001 | PRD00 |
| PRD00-REQ-002 | Phase 1 | Database Management, Log Analytics, Operations Insights, APM | All primary journeys | PRD00-AC-002 | PRD00 |
| PRD00-REQ-003 | Phase 2 | Events, Monitoring, Log Analytics, Streaming, Connector Hub, Functions, Queue, Oracle Autonomous Database (ADB) | All primary journeys | PRD00-AC-003 | PRD00 |
| PRD00-REQ-004 | Phase 3 | Functions, Queue, Oracle Autonomous Database (ADB) | All primary journeys | PRD00-AC-004 | PRD00 |
| PRD00-REQ-005 | Phase 3 | Database Management, Log Analytics, APM, Operations Insights | All primary journeys | PRD00-AC-005 | PRD00 |
| PRD00-REQ-006 | Phase 3 | API Gateway, Functions, Vault, Oracle Autonomous Database (ADB) | Listener outage remediation; FRA/archiver prevention and recovery | PRD00-AC-006 | PRD00 |
| PRD00-REQ-007 | Phase 3 | Database Management, Monitoring, Log Analytics, APM | Listener outage remediation; FRA/archiver prevention and recovery | PRD00-AC-007 | PRD00 |
| PRD00-REQ-008 | Phase 3 | IAM, Vault, Oracle Autonomous Database (ADB), Object Storage, Log Analytics, Audit | All primary journeys | PRD00-AC-008 | PRD00 |
| PRD00-REQ-009 | Phase 3 | Functions, Queue, Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD00-AC-009 | PRD00 |
| PRD00-REQ-010 | Phase 4 | Oracle Autonomous Database (ADB), Object Storage, Log Analytics, Notifications | All primary journeys | PRD00-AC-010 | PRD00 |
| PRD01-REQ-001 | Phase 1 | Database Management, Resource Search | All primary journeys | PRD01-AC-001 | PRD01 |
| PRD01-REQ-002 | Phase 1 | Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD01-AC-002 | PRD01 |
| PRD01-REQ-003 | Phase 1 | Base Database Service, Exadata Database Service, Resource Search | Exadata cell/ASM/CRS diagnosis and escalation | PRD01-AC-003 | PRD01 |
| PRD01-REQ-004 | Phase 1 | Database Management, Monitoring | All primary journeys | PRD01-AC-004 | PRD01 |
| PRD01-REQ-005 | Phase 1 | Database Management | FRA/archiver prevention and recovery; SQL/wait diagnosis | PRD01-AC-005 | PRD01 |
| PRD01-REQ-006 | Phase 1 | Database Management, Performance Hub, Operations Insights | SQL/wait diagnosis | PRD01-AC-006 | PRD01 |
| PRD01-REQ-007 | Phase 1 | Log Analytics | Exadata cell/ASM/CRS diagnosis and escalation | PRD01-AC-007 | PRD01 |
| PRD01-REQ-008 | Phase 1 | Operations Insights | FRA/archiver prevention and recovery; SQL/wait diagnosis | PRD01-AC-008 | PRD01 |
| PRD01-REQ-009 | Phase 1 | Database Management, Events, Log Analytics, Operations Insights | All primary journeys | PRD01-AC-009 | PRD01 |
| PRD01-REQ-010 | Phase 1; Phase 3 | Database Management, Monitoring, Log Analytics, Oracle Autonomous Database (ADB) | All primary journeys | PRD01-AC-010 | PRD01 |
| PRD02-REQ-001 | Phase 1 | Log Analytics | Exadata cell/ASM/CRS diagnosis and escalation | PRD02-AC-001 | PRD02 |
| PRD02-REQ-002 | Phase 1 | Log Analytics, Resource Search | Exadata cell/ASM/CRS diagnosis and escalation | PRD02-AC-002 | PRD02 |
| PRD02-REQ-003 | Phase 1 | Log Analytics | Listener outage remediation; Exadata cell/ASM/CRS diagnosis and escalation | PRD02-AC-003 | PRD02 |
| PRD02-REQ-004 | Phase 1 | Log Analytics, Database Management | FRA/archiver prevention and recovery; Exadata cell/ASM/CRS diagnosis and escalation | PRD02-AC-004 | PRD02 |
| PRD02-REQ-005 | Phase 1 | Log Analytics, Vault | All primary journeys | PRD02-AC-005 | PRD02 |
| PRD02-REQ-006 | Phase 2 | Log Analytics, Monitoring | Listener outage remediation; FRA/archiver prevention and recovery | PRD02-AC-006 | PRD02 |
| PRD02-REQ-007 | Phase 2 | Log Analytics | FRA/archiver prevention and recovery; Exadata cell/ASM/CRS diagnosis and escalation | PRD02-AC-007 | PRD02 |
| PRD02-REQ-008 | Phase 2 | Log Analytics, Monitoring | All primary journeys | PRD02-AC-008 | PRD02 |
| PRD02-REQ-009 | Phase 2 | Monitoring, Log Analytics, Streaming, Notifications, Connector Hub, Functions, Oracle Autonomous Database (ADB) | All primary journeys | PRD02-AC-009 | PRD02 |
| PRD02-REQ-010 | Phase 2 | Log Analytics, Streaming, Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD02-AC-010 | PRD02 |
| PRD02-REQ-011 | Phase 1; Phase 2 | Log Analytics, Monitoring | All primary journeys | PRD02-AC-011 | PRD02 |
| PRD02-REQ-012 | Phase 2 | IAM, Log Analytics, Streaming, Notifications, Connector Hub, Functions, Oracle Autonomous Database (ADB) | All primary journeys | PRD02-AC-012 | PRD02 |
| PRD03-REQ-001 | Phase 2 | Events, Monitoring, Log Analytics, Functions, Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD03-AC-001 | PRD03 |
| PRD03-REQ-002 | Phase 2 | Streaming, Queue, Log Analytics, Oracle Autonomous Database (ADB) | All primary journeys | PRD03-AC-002 | PRD03 |
| PRD03-REQ-003 | Phase 2; Phase 3; Phase 4 | Streaming, Queue, Oracle Autonomous Database (ADB), Log Analytics | All primary journeys | PRD03-AC-003 | PRD03 |
| PRD03-REQ-004 | Phase 2 | Audit, Events, Resource Search, Oracle Autonomous Database (ADB), Log Analytics | All primary journeys | PRD03-AC-004 | PRD03 |
| PRD03-REQ-005 | Phase 3 | Functions, Database Management, Log Analytics, APM | All primary journeys | PRD03-AC-005 | PRD03 |
| PRD03-REQ-006 | Phase 3 | Database Management, Events, Log Analytics | All primary journeys | PRD03-AC-006 | PRD03 |
| PRD03-REQ-007 | Phase 3 | Database Management, Operations Insights | SQL/wait diagnosis | PRD03-AC-007 | PRD03 |
| PRD03-REQ-008 | Phase 3 | Functions, Oracle Autonomous Database (ADB), Object Storage, Log Analytics | All primary journeys | PRD03-AC-008 | PRD03 |
| PRD03-REQ-009 | Phase 3 | Generative AI, Functions, Vault | All primary journeys | PRD03-AC-009 | PRD03 |
| PRD03-REQ-010 | Phase 3 | Database Management, Log Analytics, APM, Monitoring | All primary journeys | PRD03-AC-010 | PRD03 |
| PRD03-REQ-011 | Phase 3 | Notifications, Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD03-AC-011 | PRD03 |
| PRD03-REQ-012 | Phase 3 | Queue, Oracle Autonomous Database (ADB), Object Storage, Log Analytics, Functions | All primary journeys | PRD03-AC-012 | PRD03 |
| PRD04-REQ-001 | Phase 3 | Functions, IAM, Queue | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-001 | PRD04 |
| PRD04-REQ-002 | Phase 3 | Database Management, Log Analytics, Functions | All primary journeys | PRD04-AC-002 | PRD04 |
| PRD04-REQ-003 | Phase 3 | Functions, Oracle Autonomous Database (ADB), Object Storage | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-003 | PRD04 |
| PRD04-REQ-004 | Phase 3 | Functions, IAM | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-004 | PRD04 |
| PRD04-REQ-005 | Phase 3 | API Gateway, Vault, Oracle Autonomous Database (ADB), Queue, Log Analytics | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-005 | PRD04 |
| PRD04-REQ-006 | Phase 3 | Functions, IAM, Base Database Service, Exadata Database Service | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-006 | PRD04 |
| PRD04-REQ-007 | Phase 3 | Functions, Database Management, Base Database Service, Exadata Database Service | Listener outage remediation | PRD04-AC-007 | PRD04 |
| PRD04-REQ-008 | Phase 3 | Functions, Database Management, Log Analytics, Base Database Service, Exadata Database Service | FRA/archiver prevention and recovery | PRD04-AC-008 | PRD04 |
| PRD04-REQ-009 | Phase 3 | Database Management, Log Analytics, APM, Monitoring | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-009 | PRD04 |
| PRD04-REQ-010 | Phase 3 | Functions, Queue, Oracle Autonomous Database (ADB) | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-010 | PRD04 |
| PRD04-REQ-011 | Phase 3 | Queue, Streaming, Oracle Autonomous Database (ADB), Log Analytics, Functions | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-011 | PRD04 |
| PRD04-REQ-012 | Phase 3 | Audit, Log Analytics, Object Storage, Oracle Autonomous Database (ADB), IAM | Listener outage remediation; FRA/archiver prevention and recovery | PRD04-AC-012 | PRD04 |
| PRD05-REQ-001 | Phase 4 | Operations Insights, Database Management, Log Analytics, Oracle Autonomous Database (ADB) | All primary journeys | PRD05-AC-001 | PRD05 |
| PRD05-REQ-002 | Phase 4 | Operations Insights, Functions, Queue, Streaming, Oracle Autonomous Database (ADB), Log Analytics | FRA/archiver prevention and recovery; SQL/wait diagnosis | PRD05-AC-002 | PRD05 |
| PRD05-REQ-003 | Phase 4 | Operations Insights, Database Management | FRA/archiver prevention and recovery; Exadata cell/ASM/CRS diagnosis and escalation | PRD05-AC-003 | PRD05 |
| PRD05-REQ-004 | Phase 4 | Operations Insights | SQL/wait diagnosis | PRD05-AC-004 | PRD05 |
| PRD05-REQ-005 | Phase 4 | Operations Insights | SQL/wait diagnosis | PRD05-AC-005 | PRD05 |
| PRD05-REQ-006 | Phase 4 | Oracle Autonomous Database (ADB), Object Storage | All primary journeys | PRD05-AC-006 | PRD05 |
| PRD05-REQ-007 | Phase 4 | Oracle Autonomous Database (ADB), Log Analytics, Notifications | All primary journeys | PRD05-AC-007 | PRD05 |
| PRD05-REQ-008 | Phase 4 | Log Analytics, Oracle Autonomous Database (ADB) | All primary journeys | PRD05-AC-008 | PRD05 |
| PRD05-REQ-009 | Phase 4 | Database Management, Operations Insights, Log Analytics | All primary journeys | PRD05-AC-009 | PRD05 |
| PRD05-REQ-010 | Phase 4 | Operations Insights, Oracle Autonomous Database (ADB), Object Storage | SQL/wait diagnosis | PRD05-AC-010 | PRD05 |
| PRD05-REQ-011 | Phase 4 | Functions, Oracle Autonomous Database (ADB), Log Analytics, Notifications | All primary journeys | PRD05-AC-011 | PRD05 |
| PRD05-REQ-012 | Phase 4 | IAM, Vault, Object Storage, Oracle Autonomous Database (ADB), Log Analytics | All primary journeys | PRD05-AC-012 | PRD05 |
