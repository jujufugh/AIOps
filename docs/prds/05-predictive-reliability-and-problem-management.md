# Predictive Reliability and Problem Management

## Problem

The OCI AIOps Framework needs a durable way to turn slow-moving capacity,
performance, collection-health, and repeated-incident evidence into managed
problems. A forecast of future resource exhaustion, a SQL Insights finding, or
an actionable insight is useful for planning and investigation, but is not a
proof of an immediate outage. Without an explicit separation, operators may
page on delayed historical analytics, change capacity or SQL plans from one
observation, or close a problem without verifying that the underlying cause
was removed.

This PRD defines proactive reliability and post-incident problem-management
capabilities for the OCI AIOps Framework. Proactive capability identifies
credible future risk and data-collection gaps early enough to schedule human
work. Post-incident capability groups recurring incidents and related
diagnostic evidence into a versioned problem record, proposes causal
hypotheses and prevention work, and verifies the result after mitigation.

The target storage boundary uses the existing Oracle Autonomous Database
(ADB) as the sole authoritative transactional store for problem records,
lifecycle, recurrence decisions, feedback versions, idempotency, and the
transactional outbox. Object Storage holds immutable large evidence/artifacts
whose references and digests are stored in ADB. Log Analytics supplies
searchable operational evidence and receives post-commit audit projections;
it does not own problem, lifecycle, idempotency, or outbox state. Live adapters
remain target-only.

The system must preserve the distinction between an operational incident and
a problem. Current Database Management health, OCI Monitoring alarms, OCI
Events, application symptoms, and Log Analytics detections may participate in
incident detection. Ops Insights forecasts, SQL Insights, actionable insights,
AWR Hub, ADDM Spotlight, Database Management history, incident history, and
recurrence evidence enrich a problem or a planned reliability action. SQL
Insights collects every 30 minutes and presents daily curated data; SQL
Insights findings are therefore historical signals. Actionable insights are
generated daily or weekly. Neither source is an immediate outage trigger.

## Business value

- Reduce repeat incidents by converting recurrence evidence into owned,
  scheduled, and verifiable prevention work.
- Give capacity planners and DBAs an evidence-backed horizon for CPU, storage,
  memory, I/O, Exadata IOPS, and Exadata throughput decisions.
- Improve RCA quality by joining incident timelines with SQL behavior,
  collection health, AWR history, ADDM findings, Log Analytics signatures,
  Database Management history, change context, and counterevidence.
- Prevent unsafe automation by requiring corroboration, human review, explicit
  versioning, and canary validation for detector, threshold, policy, and
  runbook changes.
- Preserve an ADB-authoritative durable problem history that can be searched
  transactionally, linked to incidents, projected to Log Analytics for
  operational/audit search, and used to measure recurrence reduction.

## Personas

| Persona | Need | Decision boundary |
| --- | --- | --- |
| SRE or on-call operator | Know whether a current issue is an incident, a known problem, or a delayed risk | Uses current signals for incident response; does not page from historical problem evidence alone |
| DBA or database reliability engineer | Explain repeated SQL, resource, storage, or database behavior and select remediation | Approves database, SQL, capacity, and diagnostic actions within change policy |
| Capacity planner | Prioritize future CPU, storage, memory, I/O, IOPS, and throughput work | Schedules capacity action only after validating forecast freshness, confidence, and business horizon |
| Problem manager | Own the ProblemRecord lifecycle, recurrence policy, SLO, and review cadence | Accepts, rejects, schedules, and closes problems with evidence of verification |
| Incident commander | Connect active incidents to existing problems and avoid duplicate investigation | Maintains incident control; does not declare root cause from a single finding |
| AIOps service owner | Govern detectors, runbooks, thresholds, policies, feedback, and releases | Promotes reviewed and canary-validated versions; cannot self-modify production |
| Auditor or support engineer | Trace decisions to source evidence, licensing gates, versions, and approvals | Reviews immutable history and evidence references without requiring raw sensitive data |

## User journeys

### Proactive reliability journey

1. A scheduled adapter reads Ops Insights `DaysToReachHighUtilization` or
   `DaysToReachLowUtilization` for supported database and host CPU, storage,
   and memory resources, and Exadata CPU, storage, memory, IOPS, and
   throughput. It records forecast model, threshold policy, forecast horizon,
   resource identity, source timestamps, and `exceededForecastWindow`.
2. The adapter checks `DataFlowDelayInHrs`, `MetricCollectionErrors`, target
   coverage, permissions, and last-success timestamps. A stale forecast or
   collection failure yields an observability-gap finding, not a clean result
   and not an immediate outage incident.
3. The planner compares the forecast with current and historical Database
   Management data, resource trends, workload or business SLO, maintenance and
   change context, and where relevant Exadata IOPS/throughput history. One
   forecast cannot authorize capacity action.
4. The system emits a prioritized candidate reliability action with a planning
   horizon, evidence references, uncertainty, owner, and recommended next
   review date. A human schedules the approved change through the existing
   change process.

### Post-incident problem journey

1. The correlator selects closed or stabilized incidents with a common
   resource, normalized signature, causal hypothesis, impact profile, or
   temporal relationship. It searches incident history, Log Analytics
   recurrence signatures, Database Management history, SQL Insights, AWR Hub,
   ADDM Spotlight, recent changes, and prior ProblemRecords.
2. A recurrence candidate is created only when the merge rule and evidence
   minimum are satisfied. Similar text alone is insufficient; the record keeps
   the signature version, dimensions used, excluded counterexamples, and
   candidate confidence.
3. A reviewer evaluates impact, causal evidence, counterevidence, known error
   status, recommendations, licensing and data-access gates, owner, SLO, and
   linked incidents. The reviewer accepts, rejects, or requests more evidence.
4. An accepted problem is scheduled into a change, runbook, diagnostic, or
   engineering backlog. Remediation is bounded and approval-controlled. A
   single forecast or SQL finding cannot trigger a plan change, resize, delete,
   restart, session termination, or other capacity action.
5. After mitigation, the verifier checks recurrence, current health, workload
   impact, forecast/collection freshness, and the agreed SLO over a defined
   observation window. The ProblemRecord becomes mitigated only with recorded
   verification; unresolved recurrence reopens review as a new versioned
   episode.

### Feedback governance journey

1. An operator or reviewer labels an outcome, adds counterevidence, or marks a
   recommendation as useful, unsafe, irrelevant, or incomplete.
2. The feedback curator aggregates evidence and may propose a new detection
   rule, recurrence matcher, runbook step, threshold, or policy. It may not
   auto-promote, self-modify, or directly change production behavior.
3. A human owner reviews the proposed version, tests it against replay and
   negative cases, validates a canary in a bounded scope, records rollback
   steps, and explicitly promotes or rejects it.

## Scope

### In scope

- A target-only live Ops Insights ingestion adapter for supported forecast,
  data-flow, and collection-error metrics. The adapter is an integration
  target, not a claim that live OCI calls are implemented in this demo.
- Forecast-based proactive findings for CPU, storage, memory, and I/O where
  the source exposes them, including Exadata IOPS and throughput.
- Data quality and coverage findings based on `DataFlowDelayInHrs` and
  `MetricCollectionErrors`.
- Historical problem enrichment from SQL Insights degradation, degraded plan
  changes, invalidation storms, cursor-sharing findings, actionable insights,
  AWR Hub, ADDM Spotlight, Log Analytics recurrence signatures, Database
  Management history, incident history, changes, and RCA evidence.
- An ADB-authoritative, durable, versioned ProblemRecord repository and lifecycle:
  `candidate`, `reviewed`, `accepted`, `scheduled`, `mitigated`, and `rejected`.
- Recurrence grouping, causal confidence, counterevidence, known-error
  tracking, remediation/prevention recommendations, ownership, SLOs, linked
  incidents, and verification evidence.
- Human-reviewed feedback curation, replay testing, canary validation,
  promotion, rejection, and rollback of rule, runbook, threshold, and policy
  versions.
- Redacted evidence references and data-minimization controls suitable for
  problem records and notifications.

### Signal timing contract

| Signal family | Timing and meaning | Permitted use |
| --- | --- | --- |
| Ops Insights forecasts | Forecasted days to configured high or low utilization; refresh and data availability depend on target/source | Proactive prioritization and scheduled review; never immediate outage proof |
| `DataFlowDelayInHrs` | Hours since target data was last processed | Collection freshness and observability-gap detection; not a healthy-state assertion |
| `MetricCollectionErrors` | Count of errors by target/source metric and error category | Collection failure evidence and escalation; not an application outage trigger by itself |
| SQL Insights | Collection every 30 minutes, daily curated presentation | Historical degradation, plan-change, invalidation, and cursor-sharing problem evidence; never immediate outage trigger |
| Actionable insights | Daily or weekly generated report, depending on configuration | Review queue and problem enrichment; never immediate outage trigger |
| AWR Hub | Source AWR snapshots retained for 25 months | Long-horizon comparison and recurrence evidence; not real-time detection |
| ADDM Spotlight | AWR-derived expert findings subject to licensing, database version, target type, user, and configuration prerequisites | RCA hypothesis and recommendation evidence after gates pass |
| Database Management and incident history | Historical and current evidence according to each adapter's freshness contract | Correlation, impact, remediation verification, and RCA evidence |
| Log Analytics recurrence signatures | Parsed and normalized log signatures with parser and coverage metadata | Repeat-pattern grouping and post-incident evidence; current log detections remain governed by the incident PRD |

## Requirements

| ID | Requirement |
| --- | --- |
| PRD05-REQ-001 | The system MUST represent proactive findings separately from operational incidents and MUST classify Ops Insights forecasts, SQL Insights, actionable insights, AWR Hub, and ADDM Spotlight as delayed or historical evidence according to their source timing. It MUST retain the authoritative classification and evidence reference in ADB; searchable Log Analytics evidence remains non-authoritative. It MUST NOT open an immediate outage incident or execute an outage response from those sources alone. |
| PRD05-REQ-002 | The live Ops Insights adapter MUST be target-only, versioned, idempotent, least-privilege, and freshness-aware. It MUST commit source receipt/idempotency state and its transactional outbox entry atomically in ADB; Queue/Streaming delivery and Log Analytics events MUST NOT decide idempotency. For each target it MUST capture resource identity, metric/resource type, value, threshold policy, forecast model, forecast horizon, `exceededForecastWindow`, source time, ingest time, `DataFlowDelayInHrs`, `MetricCollectionErrors`, collection status, and evidence references. Unsupported or unavailable targets MUST be marked explicitly. |
| PRD05-REQ-003 | Forecast evaluation MUST support CPU, storage, memory, and I/O where exposed, and MUST include Exadata IOPS and throughput. It MUST require a configured planning horizon, validated freshness, a workload or business-impact context, and corroborating current or historical evidence before creating an actionable recommendation. No single forecast may authorize a plan change, resize, capacity purchase, storage operation, or other capacity action. |
| PRD05-REQ-004 | The system MUST ingest and normalize SQL Insights findings for degrading SQL, degraded plan changes, invalidation storms, cursor-sharing issues, SQL ID, plan hash, collection interval, database identity, impact, and source freshness. Because collection is every 30 minutes and presentation is daily, these findings MUST be labeled historical and MUST require corroboration before a problem recommendation or any proposed SQL action. |
| PRD05-REQ-005 | The system MUST support daily and weekly actionable insights, including new highs, big changes, degrading SQL, degraded plan changes, invalidation storms, and cursor-sharing findings. It MUST preserve the report frequency and generation time, treat the report as a review input rather than an immediate trigger, and link each finding to the underlying Ops Insights or SQL evidence. |
| PRD05-REQ-006 | The system MUST provide an ADB-authoritative durable ProblemRecord repository with immutable versions and these required fields: `schemaVersion`, `problemId`, `recordVersion`, `status`, `title`, `resourceScope`, `service`, `recurrenceSignature`, `recurrenceSignatureVersion`, `impact`, `firstSeen`, `lastSeen`, `linkedIncidentIds`, `evidenceRefs`, `causalHypothesis`, `causalConfidence`, `counterevidence`, `knownError`, `remediationRecommendations`, `preventionRecommendations`, `owner`, `slo`, `reviewDueAt`, `scheduledChangeRefs`, `verification`, `createdBy`, `reviewedBy`, `approvedAt`, and `policyVersions`. `schemaVersion` governs contract compatibility; `recordVersion` governs immutable revisions of one problem instance. Large immutable evidence belongs in Object Storage with references/digests in ADB. |
| PRD05-REQ-007 | Problem lifecycle transitions MUST be constrained to `candidate`, `reviewed`, `accepted`, `scheduled`, `mitigated`, and `rejected`. Each transition and its outbox entry MUST commit atomically in ADB and record actor, timestamp, reason, evidence delta, and record version. `accepted` MUST require human review; `scheduled` MUST include an owner and approved change or work reference; `mitigated` MUST include verification; `rejected` MUST preserve the reason and allow later reconsideration without overwriting history. Log Analytics may receive a searchable lifecycle audit projection but cannot advance lifecycle state. |
| PRD05-REQ-008 | Recurrence correlation MUST use a versioned signature composed from bounded, approved dimensions such as resource/database identity, normalized error or pattern family, component, SQL ID or plan hash where applicable, impact class, and time semantics. It MUST retain authoritative merge and non-merge decisions, occurrence count, signature version, and counterexamples in ADB. Log Analytics recurrence signatures are searchable evidence inputs only and MUST NOT become merge, lifecycle, or idempotency authority. Similar text, one incident, one SQL finding, or one forecast MUST NOT establish recurrence or root cause alone. |
| PRD05-REQ-009 | RCA output MUST include a confidence level and explanation tied to independent evidence, causal ordering, source freshness, and impact alignment. It MUST distinguish evidence that supports the hypothesis from counterevidence, identify missing evidence, state licensing or access limitations, and preserve competing hypotheses when confidence is not sufficient. A source gap MUST NOT be interpreted as proof that the hypothesis is true or false. |
| PRD05-REQ-010 | AWR Hub and ADDM Spotlight adapters MUST preserve the 25-month AWR Hub source-snapshot retention statement and MUST check ADDM Diagnostics Pack licensing, supported target type, database/version gates, collection user/grants, and required configuration before using ADDM evidence. ADB MUST retain the authoritative eligibility result and evidence reference; any immutable large exported report belongs in Object Storage. When a prerequisite is absent, the record MUST show `unavailable` or `not_eligible`, the reason, and an alternative evidence path; it MUST NOT fabricate an ADDM finding. |
| PRD05-REQ-011 | Feedback MUST be captured by a curator as an ADB-authoritative proposed version of a detector, recurrence rule, runbook, threshold, or policy. Feedback MUST NOT auto-promote or self-modify production. Promotion MUST require human review, replay tests including negative and counterevidence cases, bounded canary validation, explicit versioning, approval, and a tested rollback path. Searchable Log Analytics review/audit events are post-commit projections only. |
| PRD05-REQ-012 | The implementation MUST enforce data minimization and operational resilience: raw SQL text, credentials, secrets, full log bodies, trace contents, and diagnostic packages MUST remain outside the ProblemRecord unless an approved controlled evidence reference is used. Large immutable controlled evidence MUST reside in Object Storage with references/digests in ADB; operational/audit events MAY be projected to Log Analytics after commit. It MUST handle stale forecasts, collection failure, false recurrence merges, licensing absence, model drift, adapter timeout, duplicate delivery, unavailable source, policy rollback, repository failure, Object Storage failure, and Log Analytics projection delay/failure without claiming certainty, losing the ADB-authoritative audit trail, or treating a projection as state. Unit, integration, replay, negative, governance, and rollback tests MUST cover these cases. |

## Interfaces

### ProblemRecord contract

The ADB-authoritative durable repository stores a versioned record similar to
the following logical shape. Evidence is referenced, not copied into the
record. Any large immutable evidence object resides in Object Storage, and ADB
stores its digest-bound reference and access/retention metadata.

```json
{
  "schemaVersion": "1.0",
  "problemId": "problem-identifier",
  "recordVersion": 3,
  "status": "reviewed",
  "title": "Recurring SQL degradation after plan change",
  "resourceScope": {"databaseId": "ocid-or-stable-id"},
  "service": "service-name",
  "recurrenceSignature": "database + sql family + plan transition + impact",
  "recurrenceSignatureVersion": "r2",
  "impact": {"class": "performance", "affectedServices": [], "sloEffect": "bounded description"},
  "firstSeen": "RFC3339",
  "lastSeen": "RFC3339",
  "linkedIncidentIds": [],
  "evidenceRefs": [],
  "causalHypothesis": "bounded explanation",
  "causalConfidence": {"level": "medium", "score": 0.68, "basis": []},
  "counterevidence": [],
  "knownError": {"isKnown": false, "reference": null},
  "remediationRecommendations": [],
  "preventionRecommendations": [],
  "owner": "team-or-person",
  "slo": {"target": "bounded outcome", "dueAt": "RFC3339"},
  "reviewDueAt": "RFC3339",
  "scheduledChangeRefs": [],
  "verification": {"status": "pending", "window": null, "evidenceRefs": []},
  "createdBy": "problem-correlator",
  "reviewedBy": "problem-manager@example.com",
  "approvedAt": null,
  "policyVersions": {"correlation": "r2", "redaction": "r1"}
}
```

`schemaVersion` follows the program compatibility policy: additive optional
fields require a minor version, while removals, renames, newly required fields,
or narrowed value domains require a major version. Consumers reject
unsupported major versions, preserve unknown optional fields when relaying a
record, and record the schema version they consumed. `recordVersion` increases
for each immutable revision of one `problemId`; it is not a schema version.

### Evidence interface

Every evidence reference MUST be authoritative in ADB and identify source,
adapter/query or rule version,
resource identity, event or observation time, ingest time, freshness status,
access classification, object/query digest where applicable, and a bounded
locator. Full operational log bodies may remain in access-controlled Log
Analytics; immutable large exported evidence resides in Object Storage.
Supported evidence adapters
include:

- Ops Insights forecast, `DataFlowDelayInHrs`, and `MetricCollectionErrors`
  metrics for target-only live ingestion.
- SQL Insights daily findings and their underlying 30-minute collection
  metadata.
- Daily/weekly actionable insight report payloads.
- AWR Hub snapshots and SQL/DB performance comparisons within its 25-month
  retention boundary.
- ADDM Spotlight findings only after eligibility and licensing checks.
- Log Analytics recurrence signature, parser, query/rule, and collection
  references.
- Database Management history, current read-only diagnostics, incident
  timelines, change records, and verification observations.

### Integration boundaries

The problem manager consumes normalized incident records and historical
evidence through read-only adapters and writes authoritative problem/review
state plus the transactional outbox atomically to ADB. Queue is a
transport-only review channel, and Log Analytics receives searchable
operational/audit projections after the ADB commit. Change, ticket, notification, and
runbook systems receive approved references or requests; they do not receive
an unreviewed mutation command. The feedback curator writes proposed versions
to the ADB review repository. A separate human-controlled promotion boundary publishes
approved versions to production.

### Implementation status

| Capability | Status in this repository |
| --- | --- |
| Local incident reporter with RCA-style hypothesis and problem-management recommendation | Implemented in `src/oci_aiops_demo/reporter.py`; output is local workflow reporting and is not a durable problem repository |
| Forecast eligibility gate | Implemented as a deterministic local contract in `forecast_evaluation.py`; stale or incomplete forecasts become observability gaps and never authorize an action |
| Authenticated forecast-to-problem composition | Implemented locally in `predictive_reliability_pipeline.py`. It requires independently purpose-authenticated and ledger-committed forecast, policy-bound independent corroboration (Database Management history in the tested fixture), and two distinct closed-incident artifacts; validates exact scope, freshness, threshold coherence, impact, and recurrence; supports CPU, storage, memory, I/O, Exadata IOPS, and Exadata throughput; creates one immutable non-incident candidate; and preserves current reviewed lifecycle state on semantic replay. The local HMAC identities and in-memory commitment ledgers are not production identities or ADB-authoritative durable state |
| ProblemRecord contract and repository port | Implemented locally with bounded versioned records, hostile-history validation, compare-and-append semantics, exact one-time lifecycle capabilities, scheduled owner/change references, and verified mitigation evidence. Concrete backends exist only in local tests; no production ADB repository/outbox or Object Storage/Log Analytics adapter is included |
| Feedback promotion gate | Implemented locally in `feedback_governance.py`; it requires caller-supplied human-review, replay, negative-case, canary, approval, and rollback outcomes before returning promotion eligibility. It does not authenticate those outcomes or execute review, canary, publication, or rollback workflows. No production ADB curator/review repository/outbox or Log Analytics publisher is implemented |
| Live predictive and historical adapters | Target-only; this PRD defines Ops Insights, Database Management history, SQL Insights, actionable insights, AWR Hub, and ADDM Spotlight adapter contracts and does not claim live OCI service calls are implemented |

## Failure modes

| Failure mode | Required behavior |
| --- | --- |
| Stale forecast or `DataFlowDelayInHrs` above policy | Mark the forecast stale, create or update an observability-gap finding, suppress capacity recommendation based on it, and request collection remediation. Do not infer healthy or unhealthy resource state from stale data. |
| `MetricCollectionErrors` or partial target collection | Preserve error category, source metric, and target scope; downgrade confidence and route to collection triage. Do not treat missing metrics as zero. |
| False recurrence merge | Retain the merge decision and signature version, allow reviewer split/unlink, create a corrected record version, and prevent future merges under the rejected rule version until reviewed. |
| SQL Insights daily latency misunderstood as an outage | Label the finding historical, link its collection/presentation times, and route to problem review only. Current outage detection remains with immediate incident sources. |
| Actionable insight report delayed or absent | Record report freshness and scope, distinguish connector/report absence from no findings, and do not close a problem or assert no risk. |
| ADDM licensing absent or prerequisite/version gate fails | Set ADDM evidence to `not_eligible` with the exact gate, preserve other RCA evidence, and offer AWR Hub, DBM, incident, or Log Analytics alternatives. |
| Model drift or implausible forecast | Detect forecast instability, threshold/model version change, missing training history, or unexplained residual error; lower confidence and require human review before policy use. |
| One forecast or SQL finding requests an action | Reject the autonomous action, retain the finding as evidence, and require independent corroboration, impact, owner, change approval, and canary validation. |
| Data minimization or redaction failure | Fail closed for publication, quarantine the payload, record a bounded security error, and preserve only a controlled evidence reference. |
| ADB repository unavailable or duplicate delivery | Retry against ADB idempotently. Commit the accepted state and transactional outbox atomically in ADB, then publish to Queue and Log Analytics. Never use Queue, Object Storage, or Log Analytics as the outbox/state authority, and never execute a downstream action without the durable ADB-accepted state. |
| Proposed rule, runbook, threshold, or policy is unsafe | Keep the proposal unpromoted, record reviewer rationale, and roll back any canary version to the last approved version using the tested rollback procedure. |
| Verification window cannot be observed | Keep the problem `scheduled` or `accepted`, record missing evidence and telemetry health, and do not mark it `mitigated`. |

## Acceptance criteria

| ID | Acceptance criterion |
| --- | --- |
| PRD05-AC-001 | A replay demonstrates that an Ops Insights forecast, SQL Insights finding, actionable insight, AWR Hub observation, or ADDM finding is stored as ADB-referenced delayed/historical evidence and cannot open an immediate outage incident or execute an action without an immediate incident source and required approval. |
| PRD05-AC-002 | A target-only Ops Insights adapter records `DaysToReachHighUtilization` and `DaysToReachLowUtilization` with CPU, storage, memory, and supported I/O dimensions, including Exadata IOPS and throughput, plus `DataFlowDelayInHrs`, `MetricCollectionErrors`, freshness, threshold/model, and `exceededForecastWindow`; duplicate deliveries return the ADB-authoritative idempotency result and one outbox entry, and unsupported targets are explicit. |
| PRD05-AC-003 | Controlled fixtures show that one forecast cannot produce a plan change, resize, capacity action, or storage operation, while a reviewed recommendation with valid freshness, corroborating evidence, impact, owner, and approved change reference can enter the scheduling workflow. |
| PRD05-AC-004 | SQL Insights fixtures collected at 30-minute intervals produce daily historical findings for degradation, degraded plan changes, invalidation storms, and cursor-sharing issues; the record preserves SQL ID/plan context and rejects immediate outage handling from the finding alone. |
| PRD05-AC-005 | Daily and weekly actionable insight fixtures preserve frequency, generation time, scope, insight type, underlying evidence references, and report freshness; absence or delay is distinguishable from a true zero-result report. |
| PRD05-AC-006 | A ProblemRecord can be created and durably versioned in ADB with every required field, including schema version, record version, recurrence signature/version, impact, digest-bound Object Storage evidence refs where applicable, causal confidence, counterevidence, known error, recommendations, owner/SLO, linked incidents, and verification. A read-back after restart returns the same record and version history; a consumer accepts an unknown optional field on a supported major version and rejects an unsupported major version. |
| PRD05-AC-007 | Lifecycle tests permit only the defined statuses and require an atomic ADB state/outbox commit containing actor, timestamp, reason, and evidence delta for every transition; `accepted`, `scheduled`, `mitigated`, and `rejected` enforce their respective human-review, owner/change, verification, and reason requirements, and delayed Log Analytics projection cannot change state. |
| PRD05-AC-008 | Replay tests demonstrate correct ADB-authoritative recurrence grouping by versioned bounded signature, retain non-merge counterexamples, prevent a false merge from silently combining problems, require more than one incident or finding plus impact/corroboration before a recurrence recommendation is accepted, and prove that Log Analytics signatures remain evidence inputs only. |
| PRD05-AC-009 | RCA fixtures show confidence increasing only with independent, causally ordered, fresh, impact-aligned evidence; counterevidence and missing evidence reduce or bound confidence, and competing hypotheses remain visible when evidence is insufficient. |
| PRD05-AC-010 | AWR Hub evidence shows the 25-month retention boundary. ADDM fixtures show eligible and ineligible cases for Diagnostics Pack, target type, database/version, user/grant, and configuration gates; ineligible cases contain no fabricated ADDM finding and retain an alternative evidence path. |
| PRD05-AC-011 | Feedback tests create proposed versioned rules/runbooks/thresholds/policies but cannot change production automatically; promotion requires human approval, replay positive/negative tests, bounded canary validation, and a successful rollback test to the last approved version. |
| PRD05-AC-012 | Resilience and security tests cover stale forecasts, collection failures, false recurrence merges, licensing absence, model drift, redaction/data minimization, duplicate delivery, ADB repository/outbox failure, Object Storage failure, Log Analytics projection delay/failure, verification gaps, and policy rollback. No raw SQL text, credential, secret, full log body, trace content, or diagnostic package is present in the ProblemRecord or notification payload, and no projection becomes transactional authority. |

## Dependencies

- OCI Operations Insights target enablement, Monitoring access, supported
  forecast and collection metrics, service configuration, and target/source
  freshness metadata.
- The existing Oracle Autonomous Database (ADB) for authoritative ingestion
  receipt/idempotency, ProblemRecord/review/lifecycle state, recurrence
  decisions, and transactional outbox behavior; OCI Queue and Streaming for
  transport only; Object Storage for immutable large evidence/artifacts with
  references/digests in ADB; and Log Analytics for searchable
  operational/audit projections only. All live adapters are target-only.
- OCI Database Management read access to current and historical database,
  SQL, wait, session, resource, and change-context evidence.
- SQL Insights collection and daily curation for supported databases, with
  explicit acknowledgement of its 30-minute collection and daily presentation
  contract.
- Actionable Insights configuration and report delivery for daily or weekly
  findings.
- AWR Hub enablement and source snapshot access within its 25-month retention
  boundary.
- ADDM Spotlight eligibility, Diagnostics Pack licensing, supported database
  versions and target types, supported collection user/grants, and required
  PDB or service configuration.
- Log Analytics parsers, recurrence queries/signatures, source-entity
  association, retention, and parser/version metadata.
- Existing ADB-authoritative incident timeline, change-management system,
  runbook approval boundary, notification path, and ADB-authoritative durable
  problem repository/outbox.
- Test corpus containing recurring incidents, non-recurring lookalikes,
  delayed/failed collection, forecast drift, SQL plan changes, invalidation and
  cursor-sharing findings, ADDM gate outcomes, redaction cases, and rollback
  scenarios.

## Success metrics

- At least 95% of proactive findings used for planning meet their declared
  source freshness and coverage contract; stale or failed sources are never
  counted as clean observations.
- 100% of ProblemRecords contain required lifecycle, signature, impact,
  evidence, confidence/counterevidence, owner/SLO, linked-incident, and
  verification fields.
- 100% of accepted or scheduled problems have human reviewer identity,
  evidence references, an owner, and a due date or SLO.
- 100% of mitigated problems have verification evidence showing the
  recurrence or impact objective remained within policy for the agreed window.
- False recurrence merges remain below 2% in a labeled replay corpus, with all
  merge decisions explainable by signature and policy version.
- 0 production rule, runbook, threshold, or policy promotions occur without
  human approval, replay evidence, canary validation, and rollback reference.
- 0 ProblemRecord or notification payloads expose raw SQL text, credentials,
  secrets, full log bodies, trace contents, or diagnostic packages.
- Repeat incidents linked to an accepted problem decrease over the agreed
  observation period, measured by normalized signature and comparable impact.

## Out of scope

- Immediate outage detection, paging, or recovery based solely on Ops Insights
  forecasts, SQL Insights, actionable insights, AWR Hub, or ADDM Spotlight.
- Automated SQL plan changes, parameter changes, index changes, session kills,
  database restarts, storage operations, host resizing, or capacity purchases.
- Claiming that a forecast predicts a specific outage, root cause, or business
  impact without corroborating evidence and human review.
- Replacing OCI Incident Management, Database Management, Ops Insights, SQL
  Insights, Log Analytics, AWR Hub, ADDM, or an organization's change system.
- Universal support for every database version, target type, tenancy,
  deployment, metric, parser, or licensing configuration.
- Ingesting all live Ops Insights data; this PRD defines a target-only adapter
  boundary and does not claim live service calls are implemented in this demo.
- Storing raw SQL, raw logs, secrets, credentials, trace contents, or complete
  diagnostic packages in the ADB ProblemRecord repository.
- Self-training, self-modification, autonomous production promotion, or
  unreviewed changes to detection, recurrence, runbook, threshold, or policy
  behavior.

## References

### Local project references

- [Database AIOps Program](./00-database-aiops-program.md)
- [Database Signal and Evidence Fabric](./01-database-signal-and-evidence-fabric.md)
- [Exadata Log Intelligence and Detection](./02-exadata-log-intelligence-and-detection.md)
- [Database Incident Detection and Diagnosis](./03-database-incident-detection-and-diagnosis.md)
- [Database and Compute Signal Catalog](../SIGNAL-CATALOG.md)
- [Source Alignment](../SOURCE-ALIGNMENT.md)
- [AIOps Runbook](../RUNBOOK.md)

### Official Oracle references

- [Ops Insights Metrics](https://docs.oracle.com/en-us/iaas/operations-insights/doc/metrics.html)
- [Ops Insights Capacity Planning](https://docs.oracle.com/en-us/iaas/operations-insights/doc/capacity-planning.html)
- [Database Capacity Planning](https://docs.oracle.com/en-us/iaas/operations-insights/doc/database-capacity-planning.html)
- [Exadata Insights](https://docs.oracle.com/en-us/iaas/operations-insights/doc/exadata-insights.html)
- [Exadata Summary Daily](https://docs.oracle.com/en-us/iaas/operations-insights/doc/exadata-summary-daily.html)
- [SQL Insights](https://docs.oracle.com/iaas/operations-insights/doc/sql-insights.html)
- [SQL Insights Insights](https://docs.oracle.com/en-us/iaas/operations-insights/doc/insights.html)
- [Actionable Insights](https://docs.oracle.com/en-us/iaas/operations-insights/doc/actionable-insights.html)
- [AWR Hub](https://docs.oracle.com/en-us/iaas/operations-insights/doc/awr-hub.html)
- [ADDM Spotlight in Ops Insights](https://docs.oracle.com/en-us/iaas/operations-insights/doc/addm-spotlight.html)
- [Ops Insights Troubleshooting](https://docs.oracle.com/en-us/iaas/operations-insights/doc/operations-insights-troubleshooting.html)
- [Ops Insights Service Configurations](https://docs.oracle.com/en-us/iaas/operations-insights/doc/service-configurations.html)
