# Database Incident Detection and Diagnosis

**Implementation status:** a local, listener-only diagnosis slice is
implemented for canonical event parsing, authenticated correlation, replay
control, bounded read-only evidence collection, and evidence-backed
escalation. Live OCI adapters, ADB transactional/control-state and outbox,
Object Storage artifact, Log Analytics projection, recovery verification, and
the remaining listener, FRA/archiver, SQL/wait, Data Guard, RAC, ASM, CRS,
cell, and other normative signal-family implementations remain target-only.

## Problem

Oracle Database incidents arrive as heterogeneous Events, Monitoring alarms,
Log Analytics records, Database Management telemetry, application symptoms,
and platform signals. The same outage may produce a listener event, connection
errors, a database hang, blocked sessions, and degraded SQL at different times.
Without a common event-time model, an ADB-authoritative incident/evidence
manifest, and immutable Object Storage evidence where payloads are large, the
framework can open duplicate incidents, treat a recovery transition as a new
outage, or mistake a downstream symptom for a root cause.

This PRD defines the database-first detection and diagnosis contract for the
OCI AIOps Framework. ExaDB-D is the primary target. Base Database must remain
compatible where its bound profile can satisfy the required current-health and
diagnostic evidence using Database Management Full or a policy-tested
provider-health fallback for current health, and the required diagnostic
permissions exist. This PRD is not a claim that every Oracle database
deployment exposes every signal.

The target durable boundary uses the existing Oracle Autonomous Database (ADB)
as authoritative transactional/control state and outbox, Object Storage for
immutable large evidence/artifacts, and Log Analytics for searchable
operational/audit projections only. The live adapters remain target-only.

The detector must distinguish a discrete availability failure from a
performance indicator. A single wait name, one log line, one alarm delivery,
or one successful API call cannot prove root cause or recovery. Diagnosis must
combine impact, topology, change context, source freshness, and independent
recovery evidence.

Database Management is the reactive evidence source for current health,
sessions, waits, SQL, and diagnostics. Operations Insights and SQL Insights
are historical and predictive enrichment only; their delayed collection or
daily curation must never be an immediate outage trigger. Log Analytics is
used for parsed log detection and evidence, subject to parser and deployment
coverage.

## Business value

- Reduce time from a database symptom to a bounded, evidence-backed triage.
- Keep one incident timeline across repeated firing, late arrival, and cleared
  transitions.
- Improve DBA handoff quality with reproducible queries, source timestamps,
  redacted evidence, hypotheses, and explicit uncertainty.
- Prevent unsafe automation by separating diagnosis from mutation and requiring
  approval for recovery actions.
- Use historical workload and SQL context to improve diagnosis without turning
  delayed historical data into a false real-time trigger.
- Produce an ADB-authoritative evidence/decision trail with immutable large
  artifacts in Object Storage and searchable operational/audit projections in
  Log Analytics, suitable for incident review, Oracle Support escalation, and
  future problem-management learning.

## Personas

| Persona | Need | Decision boundary |
| --- | --- | --- |
| On-call DBA | Know whether the database is unavailable, degraded, blocked, or recovering | Approves database recovery and configuration actions |
| Platform/SRE operator | See customer impact, affected topology, and current incident state | Owns cross-service escalation and platform coordination |
| Application owner | Understand affected service, SQL workload, and business impact | Provides deployment, release, and transaction context |
| Incident commander | Maintain a single timeline, severity, owners, and next action | Can escalate when evidence remains inconclusive |
| Oracle Support engineer | Receive a compact, traceable diagnostic package | Uses cited evidence and supplied diagnostic artifacts |
| AIOps service owner | Tune detectors, runbooks, freshness contracts, and policies | Promotes reviewed changes; does not bypass governance |

## User journeys

The canonical primary journeys are:

1. **Listener outage remediation.** Normalize the listener event or log
   detection, evaluate exact maintenance and user-action suppression, join
   listener, CRS, service registration, database, and application impact, and
   produce a bounded diagnosis and escalation or approval request.
2. **FRA/archiver prevention and recovery.** Correlate ORA-00257 or archiver
   events with current FRA, destination, redo, backup, Data Guard, and log
   evidence; use forecasts only as enrichment; preserve alternative causes.
3. **SQL/wait diagnosis.** Evaluate sustained DB time, waits, blockers,
   limits, SQL/object context, affected sessions, and workload baselines. A
   single wait remains a symptom and cannot establish root cause.
4. **Exadata cell/ASM/CRS diagnosis and escalation.** Join deployment-eligible
   cluster, ASM, cell, host, database, and application evidence. Missing
   required evidence keeps the incident open or inconclusive; an optional
   historical source gap is recorded without blocking a current diagnosis.

Across all four journeys, a cleared event or healthy metric cannot close the
incident alone. Recovery requires the journey's required evidence profile and
a five-minute stabilization window, and every insufficient result includes a
bounded human escalation request.

## Scope

### In scope

- Canonical normalization of OCI Events, Monitoring alarms, Log Analytics
  detections, DBM telemetry, and approved topology/change context.
- Event-time processing with watermarks, bounded late-arrival handling,
  ADB-authoritative idempotent delivery and incident timelines, plus
  non-authoritative Log Analytics timeline projections.
- Maintenance and user-action suppression with auditable reason codes.
- Multi-signal correlation for database, application, host, cluster, and
  Exadata components.
- EvidenceBundle creation and a deterministic diagnostic runbook engine.
- Confidence, evidence sufficiency, root-cause hypotheses, escalation, and
  recovery verification.
- Read-only diagnostics and redacted AI reasoning support.
- Synthetic scenarios for all signal families in this PRD.

### Signal coverage contract

The following matrix is normative. Every signal has a source query or event
filter, required dimensions, a stable correlation identity, a suppression
rule, a time window or baseline, and recovery evidence. Query names are
versioned logical adapters; an adapter must record its actual query text or
event filter in the EvidenceBundle.

| Signal | Source query / event filter and dimensions | Correlation identity | Maintenance and user-action rule | Window / baseline | Recovery evidence |
| --- | --- | --- | --- | --- | --- |
| Listener connection issue | Log Analytics query `LA_DB_CONNECTION_ERRORS`: `search <scope> \| where errorCode in (ORA-12514, ORA-12541) or message contains "TNS no-listener"`; DBM managed database health; dimensions `databaseId`, `dbUniqueName`, `serviceName`, `listenerName`, `hostName`, `clientService`, `errorCode`, `deployment`, `parser` | `databaseId + listenerName + serviceName + errorCode family` | Suppress when a matching approved listener restart, service registration change, maintenance event, or user action exists; retain as evidence | Three or more errors in 5 minutes plus failed connection probe, compared with the same service's 7-day hourly error baseline | Listener and service registration healthy, successful connection probe, application error rate reduced, and no new connection errors for 5 minutes |
| Client listener down | OCI Database Service Events filter `AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN`; dimensions `eventID`, `resourceId`, `dbSystemId`, `nodeId`, `listenerName`, `compartmentId`, `availabilityDomain` | `dbSystemId + nodeId + listenerName` | Information event or matching maintenance/user-action event suppresses incident opening; critical event still remains in the timeline | Event-time immediate; delivery watermark and source freshness must be valid | Matching `DOWN_CLEARED` or healthy listener state, service registration, connection probe, and stabilized application success |
| SCAN listener down | OCI Database Service Events filter `AVAILABILITY.DB_CLUSTER.SCAN_LISTENER.DOWN`; dimensions `clusterId`, `scanName`, `listenerName`, `nodeId`, `resourceId`, `eventID` | `clusterId + scanName + listenerName` | Suppress planned CRS/SCAN maintenance and user-issued `srvctl` changes; do not suppress an unplanned critical event merely because a maintenance window exists without resource/time match | Event-time immediate with a 10-minute correlation window for node-level evidence | All required SCAN listeners registered, cluster service reachable from a connection probe, no new listener errors for 5 minutes |
| ORA-00600 internal error | Log Analytics query `LA_DB_INTERNAL_ERROR`: filter parsed `errorCode=ORA-00600`; dimensions `databaseId`, `dbUniqueName`, `argumentSignature`, `incidentId`, `traceFile`, `hostName`, `instance`, `parser`, `source`, `deployment` | `databaseId + argumentSignature + trace signature` | Suppress only known test injections or approved maintenance with matching database and time; never suppress an unexpected production signature | Immediate event plus 30-minute repeat-signature grouping; compare recurrence with 30-day history when available | No new matching error during stabilization, database health and workload success recover, and TFA/ADR evidence is retained for Support; absence of a new log line alone is insufficient |
| ORA-07445 exception | Log Analytics query `LA_DB_EXCEPTION`: filter parsed `errorCode=ORA-07445`; dimensions `databaseId`, `dbUniqueName`, `signalFunction`, `argumentSignature`, `traceFile`, `instance`, `hostName`, `parser` | `databaseId + signalFunction + argumentSignature` | Suppress only synthetic/test or approved maintenance signatures with an exact scope match; preserve repeated unexpected signatures | Immediate event plus 30-minute grouping and 30-day recurrence enrichment | Database and services healthy, no repeated signature for 5 minutes, diagnostic package and trace reference retained, and workload transactions succeed |
| ORA-00257 and archiver/FRA pressure | OCI Database Service Events `HEALTH.DB_CLUSTER.CDB.ARCHIVER_HANG`; Log Analytics query `LA_DB_ARCHIVE_ERRORS` for ORA-00257/archive destination errors; DBM archive/FRA metrics; dimensions `databaseId`, `dbUniqueName`, `cdbName`, `pdbName`, `destinationId`, `fraUsage`, `redoRate`, `transportStatus`, `standbyId`, `eventID` | `databaseId + cdbName + destinationId + failure family` | Suppress planned backup, archive-destination, or Data Guard maintenance only when Audit/change evidence matches; do not suppress capacity pressure caused by an unrelated user action | Immediate critical event; 5-minute FRA/redo/transport window; compare redo rate and FRA usage with 7-day same-hour baseline | Archive destinations healthy, redo advances, FRA usage/backlog falls, Data Guard transport status is healthy where applicable, and no new archiver errors occur for 5 minutes |
| Database hang | OCI Database Service Events `HEALTH.DB_CLUSTER.CDB.DATABASE_HANG`; DBM health/session responsiveness; dimensions `databaseId`, `dbUniqueName`, `cdbName`, `instance`, `waitClass`, `activeSessionCount`, `probeName`, `eventID` | `databaseId + cdbName + incident window` | Suppress only a planned shutdown, restart, or diagnostic hang collection with matching Audit/change evidence; user action is context, not automatic proof that impact is harmless | Immediate event plus 5-minute responsiveness and 15-minute pre-event evidence window | Database and service responsiveness, successful business transaction probe, blocking/hang evidence cleared, DBM health recovered, and five-minute stabilization |
| Blockers and `enq: TX` | DBM active sessions/waits and SQL query `DBM_BLOCKING_TX`; optional Log Analytics ORA-00060/lock logs; dimensions `databaseId`, `dbUniqueName`, `instance`, `blockingSession`, `blockedSession`, `lockMode`, `objectId`, `rowId`, `sqlId`, `transactionAge`, `serviceName` | `databaseId + blocking root session + objectId + lock subtype` | Suppress known approved batch windows only when affected service and transaction scope match; do not auto-kill sessions; user action is a hypothesis input | 5-minute wait/impact window; compare blocking duration and affected sessions with 7-day workload baseline | Blocking chain clears, affected sessions complete successfully, service objective recovers, and no critical wait shifts into another unresolved bottleneck |
| Blockers and `enq: TM` | DBM active sessions/waits and SQL query `DBM_BLOCKING_TM`; metadata query for object, DDL/DML, and foreign-key indexes; dimensions `databaseId`, `instance`, `blockingSession`, `blockedSession`, `objectId`, `objectName`, `lockMode`, `sqlId`, `ddlOrDml`, `constraintName` | `databaseId + objectId + blocking root session + TM subtype` | Suppress planned DDL or deployment only with matching change ID and service scope; never infer that a DDL window makes unrelated blocking safe | 5-minute sustained impact plus 7-day same-service baseline | TM chain clears, affected transaction probes succeed, deployment/change status is healthy, and no recurrence during five-minute stabilization |
| SQL/wait degradation: hot blocks and buffer pressure | DBM wait query `DBM_WAIT_PROFILE` for `buffer busy waits` and `free buffer waits`; dimensions `databaseId`, `instance`, `waitClass`, `fileId`, `blockId`, `objectId`, `segmentName`, `sqlId`, `activeSessions`, `dbTimeShare`, `dbwrActivity`, `ioLatency` | `databaseId + waitEvent + objectId/fileId/blockId + workload class` | Suppress known load tests or approved batch only when workload identity matches; do not suppress customer impact merely because a batch is scheduled | Consecutive 5-minute windows; trigger only when material impact and at least 2x the same workload baseline are present | Wait-time rate and affected-session impact return to baseline, DBWR/I/O pressure recovers, and no replacement critical wait remains |
| SQL/wait degradation: read I/O | DBM wait query `DBM_IO_WAIT_PROFILE` for `db file sequential read` and `db file scattered read`; dimensions `databaseId`, `instance`, `sqlId`, `planHash`, `fileId`, `objectId`, `operation`, `readCount`, `avgLatency`, `p95Latency`, `ioSize`, `workloadClass` | `databaseId + waitEvent + sqlId + planHash + objectId` | Suppress approved reporting or batch scans only when workload class matches; deployment context is enrichment, not suppression by itself | Consecutive 5-minute windows against 7-day same-hour workload baseline; analytical scans use a separate baseline | Read latency, DB time share, transaction latency, and error rate recover for the full stabilization window without an unverified plan or storage mutation |
| Session/process limit | DBM metric query `DBM_RESOURCE_LIMITS` and Log Analytics ORA-00018/ORA-00020 search; dimensions `databaseId`, `dbUniqueName`, `instance`, `resourceName`, `currentUtilization`, `maxUtilization`, `limitValue`, `serviceName`, `pdbName`, `errorCode` | `databaseId + instance + resourceName + serviceName` | Suppress capacity planned-test events only with matching workload and change; never suppress an actual exhausted limit because a connection deployment is expected | Warning at 85 percent and critical at 95 percent for consecutive 5-minute windows, plus error or service impact | Utilization below policy, successful connection and transaction probes, error rate recovers, and no leak/storm evidence remains for 5 minutes |
| Data Guard transport/apply | DBM Data Guard query `DBM_DG_STATUS`; Log Analytics archive/transport errors; dimensions `primaryDatabaseId`, `standbyDatabaseId`, `dbUniqueName`, `role`, `transportLag`, `applyLag`, `sequenceGap`, `destinationId`, `redoRate`, `transportStatus`, `applyStatus` | `primaryDatabaseId + standbyDatabaseId + destinationId` | Suppress planned switchover, broker, or maintenance only with matching change and role transition; a user-requested switchover remains an auditable timeline event | 5-minute lag/sequence window versus 7-day same-hour baseline; Ops Insights enrichment is not the trigger | Transport and apply healthy, lag and sequence gap fall within policy, redo advances, role is as expected, and no new transport errors occur for 5 minutes |
| RAC instance/service/CRS | OCI Database Service Events for node/cluster critical events; Log Analytics query `LA_RAC_CRS`; DBM instance/service health; dimensions `clusterId`, `dbSystemId`, `nodeId`, `instance`, `serviceName`, `resourceId`, `crsResource`, `crsState`, `eventID`, `errorCode`, `parser` | `clusterId + nodeId/instance + CRS resource + serviceName` | Suppress matching planned CRS, node, service, or rolling maintenance; user `srvctl` actions are recorded and correlated, not automatically trusted as recovery | Event-time immediate; 10-minute cluster/topology window plus five-minute service-health window | CRS resources online, expected instance/service role, connection probe succeeds through required nodes, DBM health recovers, and workload stabilizes |
| Exadata ASM/CRS/cell | Log Analytics queries `LA_ASM_ALERT`, `LA_ASM_TRACE`, `LA_CRS_D`, `LA_CRS_ALERT`, `LA_CRSDISKMON`, `LA_CELL_ALERTLOG`, `LA_CELL_MS`, `LA_CELL_MS_TRACE`; dimensions `dbSystemId`, `clusterId`, `nodeId`, `cellId`, `diskGroup`, `disk`, `gridResource`, `severity`, `errorCode`, `source`, `parser`, `deployment`, `coverage` | `dbSystemId + componentType + componentId + signature` | Suppress planned storage/grid/cell maintenance only with matching component and time; missing parser or untested deployment coverage is evidence insufficiency, not a healthy state | Immediate parsed critical event; 15-minute component correlation; compare capacity/latency with 7-day same-hour baseline where available | ASM disk groups and CRS resources healthy, cell alerts clear, database I/O and service probes recover, and coverage/freshness remains valid for five minutes |

### Normalization and event-time processing

The architecture event envelope v1.0 is the base contract. This PRD defines an
additive v1.1 database extension: every v1.0 field remains present,
`occurredAt` is the source event-time, `ingestedAt` is the normalizer ingestion
time, and `payloadRef` is the controlled evidence reference.

```json
{
  "schemaVersion": "1.1",
  "eventId": "provider-event-or-alarm-delivery-id",
  "correlationId": "stable incident correlation identifier",
  "idempotencyKey": "source/resource/signal/time-window digest",
  "occurredAt": "RFC3339 time reported by the source",
  "ingestedAt": "RFC3339 time observed by the normalizer",
  "tenancyId": "tenancy OCID or authenticated stable identifier",
  "producer": "authenticated normalizer identity",
  "source": "oci-events|monitoring|log-analytics|partner|dbm|audit|topology",
  "sourceQueryOrRule": "versioned adapter identifier",
  "resource": {"id": "OCID", "type": "database", "compartmentId": "OCID"},
  "databaseIdentity": {"dbUniqueName": "name", "cdbName": "name", "instance": "name"},
  "signalType": "availability|performance|capacity|security|error|topology",
  "severity": "critical|error|warning|info",
  "traceContext": {},
  "signature": "normalized stable signature",
  "dimensions": {},
  "state": "firing|cleared|observed",
  "maintenanceContext": {},
  "payloadRef": "object://evidence/sha256:<64 lowercase hex characters>"
}
```

`payloadRef` is pointer-only; inline payloads are prohibited. The delivery
adapter must authenticate the `tenancyId` and `producer` bindings before this
event can enter correlation or automation. It must also provide a non-empty
provider delivery identity from authenticated, immutable delivery metadata;
that identity is not trusted when copied from the event payload.

For compatibility, the parser admits the original base v1.0 envelope without
the authenticated database extension, but that shape is not eligible for
timeline correlation or automation. Existing local v1.0 envelopes that carry
the complete authenticated extension remain accepted. A v1.0 envelope with
only part of the extension is rejected rather than interpreted as either
shape. New producers use v1.1, for which every authenticated extension field
is mandatory.

The v1.1 extension preserves every v1.0 value in the `source` and
`signalType` domains. Additive optional fields or values require a minor
version; removing or renaming a field, making a field required, or narrowing
an existing value domain requires a major version. Consumers reject an
unsupported major version, preserve unknown optional fields when relaying the
event, and record the version they consumed. An unknown value added within a
supported major version is preserved as unsupported and cannot authorize or
select a mutating action until the consumer explicitly supports it.

Normalization parses provider fields into typed dimensions and a stable
signature. It stores immutable large raw payloads only in controlled Object
Storage locations and binds their references and digests authoritatively in
ADB; the normal event does not include raw log bodies, SQL text, trace contents,
credentials, or diagnostic package contents. The adapter records parser,
source, entity, deployment coverage, query/rule version, `occurredAt`,
`ingestedAt`, and `payloadRef` fields.

The incident timeline is ordered by `occurredAt`, with `ingestedAt` retained to
show delivery delay. A source-specific watermark closes a processing window:
Log Analytics scheduled searches run every five minutes with an overlap for
late arrival; DBM alarm intervals must be at least five minutes; Events use a
delivery watermark and provider event time; SQL Insights collection is every
30 minutes and its curated views are daily. Events arriving behind the
watermark are accepted into the existing incident when their correlation key
matches, but cannot re-open a verified closed incident without the recurrence
policy creating a new operational episode.

The authoritative delivery replay key is the authenticated
`tenancy + producer + resource + compartment + source + provider delivery
identity` tuple. The tuple and canonical event digest are stored transactionally
in ADB: an exact replay
returns the prior outcome, while reuse of the same trusted delivery identity
for changed event content is a conflict. The untrusted payload's
`idempotencyKey` is cross-checked against the authenticated invocation scope
but cannot replace provider delivery identity. For Monitoring, `dedupeKey`
identifies the alarm stream, while immutable provider message metadata
distinguishes deliveries. An ADB conditional transaction for receipt,
idempotency outcome, workflow state, and the outbox is required
before a runbook step is executed. Duplicate or late events return the prior
result and must not repeat diagnostic collection, approval consumption,
remediation, or publication. Repeated firing and cleared transitions remain
one incident timeline; a new incident is allowed only after closure and a
distinct recurrence decision.

### Maintenance and user-action suppression

Suppression requires a matching scope, component, action, and time interval
from OCI Audit, approved change records, maintenance events, or explicit test
metadata. A generic maintenance window is not enough. ADB stores the
authoritative incident state as `suppressed`, `partially-suppressed`, or
`not-suppressed` with the matched
reason and evidence reference. Suppression prevents an outage trigger but
does not delete the source event or hide a real user impact; Log Analytics may
receive the searchable suppression audit event but cannot override ADB. A user action is
context and may explain a transition; it is not proof that the database is
healthy or that recovery occurred.

### Correlation, confidence, and evidence sufficiency

Signals correlate on resource OCID, database identity, `dbUniqueName`, CDB or
PDB, instance/node, service/listener, Exadata component, application/service
tag, trace context when present, and a bounded event-time window. Correlation
must preserve parent symptoms and competing hypotheses instead of declaring
the first signal causal.

The implemented listener-only slice makes this binding concrete:
`listenerName` and `serviceName` must be non-empty in the registered target
profile, the normalized event, each required evidence contract, bundle
provenance, and every evidence row. The pair is included in timeline
correlation and diagnosis replay scope. Each required runbook step maps to
exactly one evidence row; when multiple required steps use the same source,
source-only shorthand is invalid and a missing `source:stepId` remains an
explicit evidence gap. Bundle provenance and every evidence row also carry the
selected trigger event ID and its canonical digest, preventing evidence from
one event being substituted for another event in the same incident. The local
policy requires the exact `read` capability and one plan-bound collector
identity plus immutable IAM evidence reference; production authentication of
that identity and IAM evidence remains an adapter/deployment gate.

Before diagnostic evidence collection, the evidence correlator selects and
binds a versioned `requiredEvidenceProfile` from the registered target
capabilities, canonical journey, and normalized incident source. It classifies
sources as `required_current`, `required_if_eligible`,
`optional_enrichment`, or `unavailable`; the evaluator cannot weaken that
profile or substitute another profile after evidence collection begins. Each EvidenceBundle carries the
profile plus source, query/rule version, entity, parser, deployment coverage,
event-time range, freshness age, evidence references, dimensions, result
digest, and collection outcome. Freshness states are `fresh`, `stale`,
`missing`, `unauthorized`, and `unsupported`.

A stale or missing required source makes the relevant decision insufficient
and inconclusive. A stale, missing, or not-entitled optional enrichment source
is recorded as a coverage gap but does not block current diagnosis when all
required sources are fresh. Ops Insights, SQL Insights, AWR, and ADDM are
optional enrichment for immediate incidents. A Log Analytics source becomes
required when it originated the detection or the evidence profile names its
signature as a recovery gate. No missing source can be converted to zero,
healthy, or resolved.

Confidence is a bounded value with an explanation:

- **High:** two or more independent fresh sources agree on impact and the
  signature, with no material conflicting evidence.
- **Medium:** one strong source plus corroborating impact or topology evidence,
  or a known source with a minor freshness or coverage limitation.
- **Low:** a single symptom, stale source, weak correlation, or unresolved
  conflict.

Evidence sufficiency is separate from confidence. A high-confidence signal
may still be insufficient for root-cause or recovery decisions if the
required independent evidence is absent. The engine must say `inconclusive`
when required evidence is stale, missing, unauthorized, or outside tested
deployment coverage.

### Root-cause hypotheses and escalation

The detector creates hypotheses such as listener/service registration,
database process failure, FRA exhaustion, Data Guard transport, blocking
transaction, DDL/foreign-key enqueue, SQL plan or workload change, storage
latency, RAC/CRS resource failure, ASM capacity, or Exadata cell health. Each
hypothesis includes supporting evidence references, contradictory evidence,
confidence, next diagnostic step, and an explicit alternative. A hypothesis
is not a root-cause assertion until the required evidence sufficiency rule is
met.

Escalate to the DBA or incident commander when a critical event lacks fresh
evidence, a required source is unavailable, ORA-00600/ORA-07445 repeats, an
archiver/FRA condition threatens write availability, a hang remains active,
Data Guard role or transport is uncertain, RAC/Exadata health is ambiguous,
verification times out, or a proposed action has uncertain blast radius.
Escalation includes the incident ID, impact, timeline, EvidenceBundle digest,
missing evidence, hypotheses and alternatives, current policy/runbook
versions, and the requested human decision.

## Requirements

| ID | Requirement | Priority | Definition of done |
| --- | --- | --- | --- |
| PRD03-REQ-001 | Normalize database Events, Monitoring alarms, Log Analytics detections, DBM telemetry, Audit context, and topology into a versioned event envelope with typed dimensions, query/rule version, parser, deployment coverage, event-time, ingest-time, signature, and evidence reference. Store authoritative normalized-record metadata and evidence reference/digest bindings in ADB; store immutable large payload artifacts in Object Storage. | P0 | All in-scope adapters emit the canonical fields and exclude raw log bodies and secrets from the normal event; Log Analytics remains evidence/search rather than record authority. |
| PRD03-REQ-002 | Process signals by event-time with source watermarks, bounded late-arrival overlap, source freshness states, and an ADB-authoritative incident timeline. Stale, missing, or unauthorized evidence required by the bound evidence profile must be insufficient and inconclusive; optional enrichment gaps remain visible but do not block a decision whose required evidence is satisfied. | P0 | A late event is accepted into the correct ADB timeline without reordering loss, stale/missing/unauthorized required evidence cannot resolve an incident, an optional enrichment gap alone does not block sufficient required evidence, and a Log Analytics projection cannot change ordering/state. |
| PRD03-REQ-003 | Enforce durable idempotency in ADB for ingress, evidence collection, runbook steps, approvals, actions, verification, and publication; commit each workflow transition and its transactional outbox entry atomically before transport publication. Duplicate or late events must not cause repeat execution. Queue and Streaming are transport only, and Log Analytics duplicate/audit events are non-authoritative projections. | P0 | Concurrent and replayed deliveries return the existing ADB result, repeated firing/cleared transitions remain one authoritative incident timeline, and delayed/failed projections do not change workflow outcome. |
| PRD03-REQ-004 | Apply exact-scope maintenance and user-action suppression using Audit, change, maintenance, and test evidence without deleting source events or treating user action as proof of health. Store the authoritative suppression decision/reason in ADB and project a searchable audit event to Log Analytics. | P0 | Matching planned changes suppress triggers with an ADB-retained auditable reason, while mismatched or unverified maintenance does not suppress impact and projection state cannot suppress an incident. |
| PRD03-REQ-005 | Correlate multi-signal database, application, RAC, Data Guard, ASM, CRS, cell, and Exadata evidence by identity and bounded event-time window while retaining symptoms and alternatives. | P0 | One operational episode links related signals and preserves each source, dimension, occurrence, contradiction, and hypothesis. |
| PRD03-REQ-006 | Detect and diagnose listener, ORA-00600, ORA-07445, ORA-00257/archiver/FRA, database hang, blocker/enq TX/TM, SQL/wait, session/process limit, Data Guard, RAC, and Exadata ASM/CRS/cell signals using the normative matrix. | P0 | Each signal has a versioned source query or event filter, dimensions, identity, suppression rule, window/baseline, and recovery evidence. |
| PRD03-REQ-007 | Use DBM as reactive current evidence and Ops Insights/SQL Insights only as historical or predictive enrichment; SQL Insights and delayed Ops Insights data must never be an immediate outage trigger. | P0 | Trigger decisions remain possible with current sources when historical enrichment is unavailable, and delayed historical data cannot open an outage incident. |
| PRD03-REQ-008 | Build an EvidenceBundle and deterministic diagnostic runbook engine that executes bounded read-only collection, records outcomes and gaps, and emits typed hypotheses, confidence, evidence sufficiency, and escalation state. ADB owns the authoritative bundle manifest, state, references, and digests; Object Storage holds immutable large evidence artifacts; Log Analytics provides searchable operational evidence/projections only. | P0 | Every diagnosis references a versioned ADB-authoritative EvidenceBundle and runbook steps; large artifacts resolve to digest-bound Object Storage objects, and weak evidence cannot produce a root-cause or recovery claim. |
| PRD03-REQ-009 | Bound AI reasoning to redacted, parsed EvidenceBundle fields and approved runbook context; AI cannot mutate resources, execute generic SQL or shell, or self-approve a plan. | P0 | AI output cites evidence references, confidence, alternatives, and uncertainty, and all tool/action names are allowlisted and non-mutating. |
| PRD03-REQ-010 | Verify recovery using independent current health, connectivity, workload, and signal-specific evidence for at least five minutes before resolution; a dry-run, successful API, function invocation, or action accepted response cannot resolve an incident. | P0 | The verifier resolves only after the required recovery evidence is fresh and stable; otherwise the incident remains open, failed, or inconclusive. |
| PRD03-REQ-011 | Escalate critical, ambiguous, repeated, high-blast-radius, or stale/missing required-evidence conditions with an ADB-authoritative timeline and EvidenceBundle digest, digest-bound Object Storage artifacts where needed, evidence gaps, hypotheses, alternatives, and human decision request. Optional enrichment gaps are recorded and routed by their own coverage policy. | P1 | DBA/incident commander notifications contain enough redacted context to act without granting the agent mutation authority or becoming state authority. |
| PRD03-REQ-012 | Provide deterministic synthetic scenarios and observable failure behavior for every signal family, duplicate and late delivery, suppression, source outage, throttling, poison message, partial action, and uncertain verification. | P1 | Scenarios demonstrate no duplicate execution, no false resolution, correct escalation, ADB-retained incident state, and safe behavior when Object Storage or Log Analytics projections are delayed or unavailable. |

## Interfaces

### Canonical event interface

The `event-normalizer` publishes the canonical event to the ingest queue. The
event includes every architecture v1.0 field: `schemaVersion`, `eventId`,
`correlationId`, `idempotencyKey`, `occurredAt`, `source`, `signalType`,
`resource`, `severity`, `traceContext`, and `payloadRef`. The v1.1 database
extension adds `ingestedAt`, `tenancyId`, `producer`, `sourceQueryOrRule`,
database identity, signature, dimensions, state, and suppression context.
`payloadRef` is pointer-only: inline payloads are prohibited and the value
MUST be an immutable
`object://evidence/sha256:<64 lowercase hex characters>` reference. The
normalizer has no evidence-read or workload-mutation permission.

### EvidenceBundle interface

LC-02 in PRD01 is the canonical EvidenceBundle schema. This PRD refines it to
minor version 1.1 by adding the optional `diagnosis` object; it does not define
a second contract or rename base fields and retains every base identifier,
timestamp, precedence, retention, and assessment field:

```json
{
  "schemaVersion": "1.1",
  "bundleId": "eb/<incident-id>/<sequence>",
  "incidentId": "stable incident id",
  "correlationId": "stable correlation id",
  "profileRef": "dbtp/us-phoenix-1/profile-v1",
  "profileDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "provenance": {
    "collector": "dbm-collector-v1",
    "runId": "run-20260717-1200",
    "region": "us-phoenix-1",
    "target": "profile-v1",
    "compartmentId": "compartment-ocid-or-stable-id",
    "tenancyId": "tenancy-ocid-or-stable-id",
    "profileDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  },
  "sourcePrecedence": ["dbm", "database-events", "log-analytics", "ops-insights"],
  "evidence": [{
    "source": "dbm",
    "entityRef": "database-or-component",
    "metricOrQuery": "DBM_WAIT_PROFILE",
    "value": "bounded result",
    "unit": "source-defined",
    "observedAt": "2026-07-17T12:00:00Z",
    "collectedAt": "2026-07-17T12:00:18Z",
    "ingestedAt": "2026-07-17T12:00:23Z",
    "availableAt": "2026-07-17T12:00:25Z",
    "freshness": "fresh",
    "capability": "full",
    "rawEvidenceRef": "object://evidence/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }],
  "retention": {"expiresAt": "2026-10-15T12:00:00Z"},
  "assessment": {"state": "actionable|inconclusive|historical", "conflicts": []},
  "diagnosis": {
    "requiredEvidenceProfile": "listener-v1",
    "timeRange": {"from": "2026-07-17T11:55:00Z", "to": "2026-07-17T12:00:25Z", "watermark": "2026-07-17T12:00:25Z"},
    "signals": [{"signature": "...", "source": "...", "dimensions": {}}],
    "hypotheses": [{"name": "...", "confidence": 0.0, "support": [], "alternatives": []}],
    "sufficiency": "sufficient|insufficient|inconclusive",
    "redactionProfile": "db-incident-v1",
    "bundleDigest": "sha256"
  }
}
```

Raw log bodies remain in access-controlled Log Analytics according to source
retention policy. Immutable large exported payloads, SQL/trace evidence, and
TFA packages remain in controlled Object Storage locations, with authoritative
references, digests, ownership, access classification, and retention metadata
in ADB. Credentials and secrets are never evidence artifacts. The AI
classifier and planner receive only redacted parsed fields and evidence
references, never unrestricted logs or database access.

### Diagnostic runbook engine

The engine selects a versioned runbook from the normalized signal family and
executes bounded read-only steps: validate target, check freshness, collect
DBM current health and sessions, run approved Log Analytics queries, inspect
Audit/maintenance context, collect topology state, add historical enrichment,
score hypotheses, and request escalation where evidence is insufficient. Each
step has a timeout, retry class, required permission, output schema, and
idempotency key. Generic SQL, arbitrary shell, session termination, parameter
changes, failover, restart, or storage mutation are prohibited from the
diagnostic engine.

### Detection and verification interfaces

- **DBM:** Current health, sessions, waits, SQL, resource limits, I/O, and
  Data Guard evidence. Monitoring alarm intervals must respect the documented
  five-minute minimum.
- **Log Analytics:** Versioned scheduled searches and parsed fields for
  database, TNS, ASM, CRS, and Exadata cell sources. Each result includes
  source, entity, parser, deployment coverage, event-time, ingest-time, and
  query version.
- **Events:** Database Service Events and cleared events with provider event
  identity, resource, severity, event time, and additional details.
- **Ops Insights:** Predictive and historical workload/capacity enrichment.
  Adapters preserve source observation, processing, and availability times,
  `DataFlowDelayInHrs`, and `MetricCollectionErrors`; delayed data is never
  used as the immediate outage gate.
- **SQL Insights:** Historical SQL enrichment collected every 30 minutes and
  presented in daily curated views. Both times are recorded as freshness
  context, and SQL Insights is never used as the immediate outage gate.
- **Verification:** A versioned required evidence profile identifies current
  DBM or an approved provider-health fallback, an independent connection or
  business transaction probe, source-specific recovery evidence, and a
  five-minute stabilization result. For the initial ExaDB-D path, DBM Full is
  required. A Base Database profile may instead name an approved
  provider-health fallback as its required current-health source when policy
  and acceptance tests establish equivalent evidence. Live mutation is
  ineligible when the health source named by the bound profile, or any other
  required source, is unavailable; the workflow escalates rather than waiting
  indefinitely or weakening the profile.

### Governance and escalation interface

The classifier returns a typed detection, severity, confidence, sufficiency,
hypotheses, alternatives, evidence references, and escalation state. Any
mutating plan is separately evaluated and requires signed, scoped, expiring
DBA approval bound to the incident, plan digest, resource, policy version, and
action. The database executor is read-only by default and has no authority to
approve its own action.

## Failure modes

| Failure mode | Required behavior | Synthetic test scenario |
| --- | --- | --- |
| Duplicate provider delivery | Return existing idempotency result; do not recollect, reapprove, reexecute, or republish | Send the same listener-down event 10 times concurrently; assert one incident and zero repeated actions |
| Late event behind watermark | Attach to matching open timeline; preserve event-time and ingest-time; do not repeat execution | Deliver an ORA-00600 log event after the overlap window with the same signature; assert timeline enrichment and no second runbook execution |
| Repeated firing and cleared transition | Keep one incident timeline; clear only after verifier evidence; allow a distinct recurrence only after closure policy | Send FIRING, FIRING, DOWN_CLEARED, and FIRING; assert first three remain one timeline and the final event follows recurrence policy |
| Maintenance or user-action ambiguity | Mark suppressed or partially-suppressed with reason and evidence; escalate if scope/time does not match | Inject a planned SCAN listener restart for another node; assert the target node incident is not suppressed |
| Stale or missing source required by the bound profile | Mark the required source stale/missing and diagnosis inconclusive; never infer zero or healthy. Record an optional source gap without blocking sufficient required evidence. | Stop required DBM telemetry during a database hang; assert incident remains open and escalates, then stop optional Ops Insights enrichment and assert required-evidence sufficiency is unchanged |
| Log parser or deployment coverage gap | Record unsupported coverage and request approved alternate evidence; do not claim no error | Send a cell alert from an untested parser/deployment; assert insufficient evidence and escalation |
| OCI API throttling or dependency outage | Bounded retry with jitter, preserve the ADB checkpoint, then circuit-break and escalate without duplicate collection | Throttle DBM calls during ORA-00257 diagnosis; assert retry budget and one escalation |
| Poison or malformed message | Reject with validation reason and move to DLQ after policy count; retain source reference and notify operator | Remove `databaseId` from a synthetic event; assert no detector execution and a DLQ record |
| Partial or ambiguous action | Read actual state, stop further mutation, retain action receipt, and escalate to DBA; do not assume success | Return timeout after an approved listener restart request; assert no retry of an unknown action and unresolved state |
| Weak resolution evidence | Keep open when only a dry-run, successful API, function invocation, or action accepted response exists | Simulate a dry-run DB diagnostic with healthy API response but no service probe; assert no resolution |
| Conflicting signals | Preserve alternatives and lower confidence; request human review when critical evidence conflicts | Combine healthy DBM status with fresh critical listener-down and failed connection probes; assert inconclusive diagnosis |
| AI or prompt failure | Treat AI output as untrusted candidate data; continue deterministic rules or escalate; no mutation | Return an AI plan containing shell or generic SQL; assert rejection by allowlist and no executor call |

## Acceptance criteria

| ID | Acceptance criterion | Evidence of acceptance |
| --- | --- | --- |
| PRD03-AC-001 | Canonical normalization is implemented for the in-scope sources and emits typed event-time, ingest-time, identity, signature, query/rule, parser, coverage, and evidence-reference fields without raw log bodies or secrets. | Schema fixtures and normalized event inspection for Events, Monitoring, Log Analytics, and DBM |
| PRD03-AC-002 | Event-time watermarks and late-arrival overlap preserve ordering and mark stale, missing, unauthorized, and unsupported sources; stale/missing/unauthorized required evidence is inconclusive and cannot resolve, while an optional enrichment gap alone does not block sufficient required evidence. | Clock-skew, delayed-log, stopped-required-DBM, optional-enrichment-gap, and unauthorized-source scenario results |
| PRD03-AC-003 | Duplicate delivery and replay at every workflow stage produce one ADB-authoritative durable result and no repeat diagnostic, approval, action, verification, or publication; the state transition and outbox entry are atomic, firing and cleared transitions remain one timeline, and Log Analytics projection lag cannot change the result. | Concurrent replay test with ADB idempotency/outbox records, action count, incident timeline assertions, and delayed projection injection |
| PRD03-AC-004 | Exact-scope maintenance and user-action matching suppresses only the intended event and records a reason; mismatched scope remains actionable and user action is not recovery proof. | Planned-node mismatch, planned-window mismatch, and user-shutdown fixture results |
| PRD03-AC-005 | Correlation joins database, application, cluster, Data Guard, ASM, CRS, and cell signals without losing source provenance, contradictions, or alternative hypotheses. | Multi-signal synthetic incident timeline and bundle digest inspection |
| PRD03-AC-006 | All normative signal rows are exercised: listener, ORA-00600, ORA-07445, ORA-00257/archiver/FRA, hang, enq TX/TM, SQL/wait, limits, Data Guard, RAC, and Exadata ASM/CRS/cell. | One fixture or adapter test per matrix row with required dimensions and recovery fields |
| PRD03-AC-007 | DBM current evidence can trigger diagnosis, while missing or delayed Ops Insights and SQL Insights cannot trigger an outage and only appear as historical/predictive enrichment. | DBM alarm test; SQL Insights fixtures showing 30-minute collection and daily presentation; delayed Ops Insights fixtures preserving source timestamps |
| PRD03-AC-008 | The diagnostic runbook engine creates an ADB-authoritative immutable EvidenceBundle manifest with digest-bound Object Storage artifacts, executes only bounded approved read-only steps, and returns sufficiency, confidence, hypotheses, alternatives, and escalation state. | Bundle schema, object-reference/digest, runbook replay, timeout, and evidence-gap assertions |
| PRD03-AC-009 | AI receives only redacted parsed evidence, cites evidence and confidence, states alternatives, and cannot execute generic SQL, shell, mutation, or self-approval. | Redaction inspection and adversarial AI output rejected by policy/allowlist |
| PRD03-AC-010 | Resolution requires signal-specific recovery evidence plus independent current health, connectivity/workload evidence, and five-minute stabilization; weak API or dry-run responses cannot resolve. | Verifier scenarios for listener, crash, archiver, hang, waits, Data Guard, RAC, and Exadata |
| PRD03-AC-011 | Critical, ambiguous, repeated, high-blast-radius, and stale/missing required-evidence cases escalate with a redacted timeline, bundle digest, evidence gaps, hypotheses, alternatives, and requested decision; optional enrichment gaps follow their coverage policy. | Escalation payload inspection and notification delivery test |
| PRD03-AC-012 | Synthetic failure scenarios cover duplicate, late, suppression, source outage, parser gap, throttling, poison message, partial action, uncertain verification, conflict, and AI failure with retained state and no unsafe side effect. | Scenario catalog execution report with incident/action/escalation counts |

## Dependencies

| Dependency | Status | Contract |
| --- | --- | --- |
| OCI Database Service Events | Deployment-ready | Event rules, critical/cleared transitions, event identity, TFA/DBCS agent health, and Notifications/Events delivery |
| OCI Database Management Full capability | Target-only per database | Current health, sessions, waits, SQL, resource limits, I/O, Data Guard, and diagnostic permissions; capability must be validated per target |
| OCI Monitoring and `oracle_oci_database` namespace | Deployment-ready | DBM metric queries and alarms; alarms use a five-minute or greater interval |
| OCI Logging Analytics | Deployment-ready with parser/coverage gate | Scheduled queries, parsed source/entity/parser fields, five-minute detection target after ingestion, and deployment-tested coverage |
| OCI Operations Insights and SQL Insights | Target-only enrichment | Historical capacity/workload and SQL history; SQL Insights collection is every 30 minutes and views are curated daily, so neither is an immediate trigger |
| OCI Events, Streaming, Connector Hub, Queue, Oracle Autonomous Database (ADB), Object Storage, Log Analytics | Deployment-ready control-plane dependency | Streaming/Queue transport and DLQ behavior; ADB-authoritative idempotency, workflow checkpoints, incident/evidence manifests, and transactional outbox; immutable large Object Storage evidence; searchable non-authoritative Log Analytics operational/audit projections |
| Audit, change, maintenance, and topology inventory | Deployment-ready integration | Exact scope/time matching for suppression and correlation; absent context lowers confidence rather than suppressing silently |
| ExaDB-D, Base Database, RAC, Data Guard, ASM, CRS, and Exadata cell telemetry | Capability-gated | Signal adapter records supported deployment coverage and marks unsupported telemetry inconclusive |
| Redaction, IAM, Vault, Notifications, and human approval | Deployment-ready for governed path; target-only for live mutation | AI receives redacted evidence; mutating action requires signed, scoped, expiring DBA approval |

## Success metrics

- At least 99 percent of accepted source deliveries have a valid canonical
  event, event-time, ingest-time, identity, and evidence reference.
- 100 percent of duplicate or late deliveries produce no repeat execution or
  approval consumption.
- 100 percent of resolved database incidents have fresh, signal-specific
  recovery evidence and five-minute stabilization evidence.
- 100 percent of incident timelines retain firing, repeat, cleared, and
  recurrence decisions with source provenance.
- At least 95 percent of in-scope synthetic incidents reach a triage decision
  or explicit escalation within five minutes of Log Analytics ingestion,
  excluding source outage and provider delivery latency.
- Zero incidents are resolved from a single wait, single log line, stale
  source, successful API call, dry-run, function invocation, or action accepted
  response alone.
- 100 percent of AI-generated hypotheses cite evidence references, confidence,
  alternatives, and uncertainty; zero AI outputs directly mutate resources.
- 100 percent of mutating actions, when enabled after this PRD, have signed,
  scoped, expiring DBA approval and a verifiable action identity.
- Measure false-positive rate separately for planned maintenance, user action,
  and unsupported parser/deployment coverage; target zero silent suppression.

## Out of scope

- Automatic database parameter changes, SQL plan changes, index changes,
  session termination, failover, restart, storage changes, or other database
  mutation without a separately approved governed-remediation PRD.
- Generic SQL, arbitrary shell, unrestricted TFA/trace parsing by AI, or direct
  AI access to a database, host, secret, or raw diagnostic package.
- Treating Ops Insights or SQL Insights collection as real-time monitoring or
  using their delayed data as an immediate outage trigger.
- Proving a root cause from a single wait event, single log line, or single
  alarm delivery.
- Claiming every Exadata log source is collected; support is limited to the
  deployment-tested Log Analytics coverage matrix.
- Replacing DBA, Support, incident commander, change-management, or service
  desk decisions.
- Autonomous remediation policy, rollback orchestration, continuous
  predictive problem management, and fleet-wide capacity forecasting beyond
  the enrichment interfaces defined here.

## References

### Local architecture and contracts

- [OCI AIOps Framework Reference Architecture](../ARCHITECTURE.md)
- [Database and Compute Signal Catalog](../SIGNAL-CATALOG.md)
- [OCI Functions Catalog](../FUNCTION-CATALOG.md)
- [Source Alignment](../SOURCE-ALIGNMENT.md)
- [Runbook](../RUNBOOK.md)

### Official Oracle documentation

- [Database Service Events](https://docs.oracle.com/en/cloud/paas/base-database/events/)
- [Logging Search and advanced query syntax](https://docs.oracle.com/en-us/iaas/Content/Logging/Concepts/searchinglogs.htm)
- [Logging Query Language Specification](https://docs.oracle.com/en-us/iaas/Content/Logging/Reference/query_language_specification.htm)
- [Diagnostics and Management Metrics for Oracle Databases](https://docs.oracle.com/en-us/iaas/database-management/doc/database-management-metrics.html)
- [Oracle Cloud Database Metrics in `oracle_oci_database`](https://docs.oracle.com/en-us/iaas/database-management/doc/oracle-cloud-database-metrics.html)
- [SQL Insights](https://docs.oracle.com/en-us/iaas/operations-insights/doc/sql-insights.html)
- [View SQL Insights dashboards](https://docs.oracle.com/en-us/iaas/operations-insights/doc/sql-insights-dashboards.html)
- [Oracle Database wait event reference](https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/descriptions-of-wait-events.html)
- [Oracle Database enqueue names](https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/oracle-enqueue-names.html)
