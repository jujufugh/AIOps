# Exadata Log Intelligence and Detection

**Implementation status:** local coverage/source registries, source-entity
bindings, pointer-only detection events, deterministic and scheduled rules,
collection-health evaluation, and idempotent routing simulations are
implemented. Live Log Analytics collection and deployment validation,
Monitoring alarms, Streaming, Notifications, Connector Hub, Functions, IAM,
and query adapters remain target-only.

## Problem

Exadata Database Service on Dedicated Infrastructure (ExaDB-D) exposes a distributed operational surface across VM guests, databases, listeners, ASM, Cluster Ready Services (CRS), Linux, and, depending on deployment and access controls, storage cells. Operators need a dependable way to associate each observed signal with the correct database, VM, cluster, host, source, and time window, then detect deterministic errors and evolving patterns without treating unavailable telemetry as proof that no problem exists.

Oracle Log Analytics is the first-class log collection, parsing, masking, search, detection, and evidence platform for this PRD. ExaDB-D VM guest database, listener, ASM, CRS, and Linux sources are primary. Cell raw-log access is deployment-dependent and must be explicitly represented as unavailable when the deployment does not provide it. ExaCLI output is evidence only where the deployed ExaDB-D access model supports the command and permission; it is not a substitute claim that raw cell logs are collected.

The product must make coverage and confidence visible. It must make no universal Exadata log coverage claim. A missing, stale, or inaccessible source is a coverage state and an inconclusive operational result, not a negative detection.

## Business value

- Reduce time to identify the affected ExaDB-D database, VM cluster, host, component, and likely failure signature.
- Give database and platform operators a single Log Analytics evidence path for database, listener, ASM, CRS, Linux, audit, Data Guard, and Health Monitor signals that are actually available in the deployment.
- Detect severe deterministic errors at ingest time and detect rates, sequences, flapping, absence, and recurrence with scheduled saved searches.
- Preserve a searchable, retention-governed operational detection journal in Log Analytics while keeping normalized events small and excluding raw log bodies from downstream event payloads. This journal is an evidence and audit projection only; ADB remains authoritative for detection receipt, idempotency, and workflow state.
- Make collection gaps, parser drift, late arrival, masking behavior, and IAM failures auditable so an operator can distinguish no evidence from no telemetry.

## Personas

| Persona | Need | Decision enabled |
| --- | --- | --- |
| ExaDB-D database administrator | Database alert, trace, incident dump, audit, Data Guard, and Health Monitor evidence associated with the right database and time window | Investigate database health, protection, and recovery risk |
| ExaDB-D platform administrator | VM guest, listener, ASM, CRS, Linux, collection, and deployment coverage visibility | Determine whether the issue is guest, cluster, host, or unavailable cell telemetry |
| SRE or incident commander | Fast, deduplicated detections with evidence references and bounded confidence | Triage, page, escalate, and coordinate response |
| Security and privacy reviewer | Deterministic masking, least privilege, retention, and cardinality controls | Approve operational use without exposing secrets or creating uncontrolled metric cost |
| AIOps framework operator | Stable event contract and replay-safe routing into the normalizer | Correlate evidence into the broader OCI AIOps workflow |

## User journeys

1. **Onboard an ExaDB-D VM cluster.** An administrator registers the deployment, VM cluster, VM, database, listener, ASM, CRS, and Linux entities. They associate supported sources to entities, assign parsers and masks, select a log group, record retention, and set expected source freshness. The resulting coverage matrix clearly marks every unsupported or deployment-dependent surface.

2. **Investigate a deterministic database failure.** A log arrives through an Oracle-defined source, is parsed and masked by Log Analytics, receives a deterministic label, and emits a detection metric. OCI Monitoring raises an alarm, which is written to OCI Streaming and sent in parallel through OCI Notifications to Slack and email. A normalizer Function creates a `LogDetectionEvent` and queries Log Analytics for time-bounded evidence rather than copying raw log bodies.

3. **Detect an evolving pattern.** Every five minutes, a saved search evaluates an overlapping, delay-aware window for rate, sequence, flapping, absence, or recurrence. The window includes the measured late-arrival allowance and a small overlap to avoid boundary misses. The rule emits a metric only when the query result meets its versioned threshold and dimensions.

4. **Explain an inconclusive result.** An operator sees that collection upload failure increased, source freshness is stale, a scheduled task did not run, or a cell source is unavailable. The detection is marked inconclusive with the health evidence and coverage state; the system does not report a clean bill of health.

## Scope

### Deployment coverage matrix

The matrix is a deployment contract, not a promise of universal Exadata log access. The `Classification` column uses only these allowed values: `directly collectible`, `database-query based`, `OCI-service exposed`, `ExaCLI-derived`, `unavailable`.

| Coverage surface | Primary deployment source or evidence | Classification | Required caveat |
| --- | --- | --- | --- |
| Database alert and attention logs | Database alert, attention, and related ADR paths on ExaDB-D VM guests | directly collectible | Requires a supported Management Agent source-entity association and readable guest paths |
| Database trace logs | Database trace paths on ExaDB-D VM guests | directly collectible | Path and volume vary by ADR and database configuration |
| Database incident dump files | ADR incident dump paths on ExaDB-D VM guests | directly collectible | Availability and retention depend on incident generation and guest storage |
| Listener alert and trace logs | Listener alert and trace paths on ExaDB-D VM guests | directly collectible | Associate each listener entity to the correct VM and listener home |
| ASM alert and trace logs | ASM diagnostic paths on ExaDB-D VM guests | directly collectible | ASM instance identity must not be collapsed into the database identity |
| CRS, CRSD, and disk monitor logs | Grid Infrastructure paths on ExaDB-D VM guests | directly collectible | Preserve cluster and node dimensions for RAC diagnosis |
| Linux syslog, secure, audit, and kernel messages | Linux files or supported agent collection on ExaDB-D VM guests | directly collectible | The implementation must describe source names and parser behavior without inventing Oracle source IDs |
| Database audit and audit XML | Database audit tables or XML files, according to the deployed database configuration | database-query based | Query/table and XML variants are separate coverage paths; source IDs are asserted only when Oracle documents them |
| Data Guard status and transport/apply evidence | Database views and supported Log Analytics database collection | database-query based | Query results describe observed state and do not imply collection of every Data Guard trace file |
| Health Monitor findings | Database Health Monitor views or supported Log Analytics database collection | database-query based | A missing result is inconclusive when the query or collection is stale |
| OCI control-plane, maintenance, and service health signals | OCI Events, Monitoring, Database service metrics, and service APIs | OCI-service exposed | Service telemetry complements guest logs and cannot replace them |
| Exadata cell health and configuration evidence | ExaCLI commands where the deployment and permissions support them | ExaCLI-derived | Evidence is deployment-dependent; command output is not a claim of raw cell-log collection |
| Exadata cell raw log files | Cell filesystem or service access not guaranteed to the customer deployment | unavailable | Mark unavailable unless access is explicitly validated; never infer raw-log coverage from ExaCLI evidence |

### Oracle-defined source registry

Where the Oracle-defined source exists and the deployment supports its collection path, the implementation must preserve the exact source identifier and map it to a documented entity type, parser, mask policy, log group, retention policy, and freshness expectation.

| Log family | Exact Oracle-defined source ID |
| --- | --- |
| Database alert logs | `DBAlertLogSource` |
| Database attention logs | `DBAttentionLogSource` |
| Database trace logs | `DBTraceLogSource` |
| Database incident dump files | `DBIncidentDumpSource` |
| Database listener alert logs | `TNSAlertLogSource` |
| Database listener trace logs | `TNSTraceLogSource` |
| ASM database alert logs | `ASMDBAlertLogSource` |
| ASM database trace logs | `ASMDBTraceLogSource` |
| CRSD logs | `CRSDLogSource` |
| CRS alert logs | `CRSAlertLogSource` |
| CRS disk monitor logs | `CRSDiskmonLogSource` |
| Linux Exadata cell alert logs | `LinuxExadataCellAlertlogSource` |
| Linux Exadata cell management server logs | `LinuxExadataMSlogSource` |
| Linux Exadata cell management server trace logs | `LinuxExadataMSTracelogSource` |

Database audit/XML, Data Guard, Health Monitor, Linux syslog, Linux secure, Linux audit, and Linux kernel coverage must use Oracle-documented source definitions or explicitly named solution-specific query/file sources. This PRD does not invent identifiers for those families.

### Collection and detection policy

- Source-entity association is mandatory for continuous guest collection. Each record must retain source ID or source name, entity ID, entity type, VM cluster, VM, database, component, and availability state.
- Oracle-defined parsers are preferred. Any custom parser must be versioned, tested against representative records, and monitored for parser drift. Parser failures must remain visible as collection or parsing health evidence.
- Masking occurs before downstream normalization and must cover credentials, tokens, connection strings, private keys, secrets, and customer-defined sensitive fields. Raw bodies remain in Log Analytics subject to its access and retention policy, not in `LogDetectionEvent` or the Streaming transport payload.
- Log groups are selected by environment and sensitivity boundary. Retention is declared for operational logs and evidence references separately, with purge and archival behavior documented per deployment.
- Source freshness is measured from the latest observed event and the latest successful collection/upload activity. Expected freshness is source-specific and is never treated as a universal interval.
- Ingest-time detection labels are deterministic and reserved for stable signatures such as known fatal database, listener, CRS, ASM, Linux kernel, or security errors. Labels include a version, severity, source family, and masking-safe dimensions.
- Scheduled saved-search detection runs every five minutes for rates, sequences, flapping, absence, and recurrence. Each query uses a delay-aware overlapping window whose late-arrival allowance is measured from observed ingest delay and periodically recalibrated. The query and rule version are retained with every detection.
- Critical detection is targeted within five minutes of Log Analytics ingestion. This is measured from Log Analytics ingest time, not from the original event time, and does not hide late-arrival latency.

## Requirements

| ID | Requirement |
| --- | --- |
| PRD02-REQ-001 | Maintain a deployment coverage registry for ExaDB-D database, listener, ASM, CRS, Linux, database-query, OCI-service, ExaCLI, and cell raw-log surfaces using only the five allowed classifications, with an explicit reason and validation timestamp for every row. |
| PRD02-REQ-002 | Require source-entity association and preserve source, entity, entity type, VM cluster, VM, database, component, deployment, region, compartment, and availability dimensions for every collected or queried signal. |
| PRD02-REQ-003 | Support the 14 exact Oracle-defined source IDs in the source registry and bind each supported source to its parser, masking policy, log group, retention policy, freshness expectation, and collection-health checks. |
| PRD02-REQ-004 | Describe and implement database audit/XML, Data Guard, Health Monitor, Linux syslog, Linux secure, Linux audit, and Linux kernel coverage without inventing Oracle-defined source IDs; distinguish database-query based evidence from directly collectible files. |
| PRD02-REQ-005 | Apply parser and masking policy before normalized event creation, record parser version and mask policy version, enforce log-group and retention decisions, and expose source freshness and collection health as first-class metadata. |
| PRD02-REQ-006 | Create versioned ingest-time label rules for deterministic error signatures with stable severity, source family, entity dimensions, and masking-safe fields; label rules must not depend on a later scheduled query. |
| PRD02-REQ-007 | Create versioned scheduled saved-search rules that run every five minutes and support rate, sequence, flapping, absence, and recurrence detection using measured late-arrival allowances and overlapping windows. |
| PRD02-REQ-008 | Emit a Log Analytics detection metric for each triggered rule and target critical detection within five minutes of Log Analytics ingestion; alarms must identify the rule, version, entity, dimensions, and evidence query. |
| PRD02-REQ-009 | Route each detection metric through an OCI Monitoring alarm to an OCI Streaming retention-bounded transport/replay stream and, in parallel, OCI Notifications Slack/email; Connector Hub must invoke a normalizer Function, and Functions must query Log Analytics for evidence. The normalizer must commit its authoritative receipt/idempotency state and transactional outbox in ADB before publishing downstream work. |
| PRD02-REQ-010 | Define schema-versioned `LogDetectionEvent` v1.0 with `entity`, `source`, `rule/query ID and version`, `event-time`, `ingest-time`, `signature`, `dimensions`, and `evidence-reference`; the normalized event must exclude raw log bodies. ADB stores the authoritative normalized-record metadata and immutable evidence binding, Object Storage stores any large exported artifact, and Log Analytics remains the searchable source/projection. |
| PRD02-REQ-011 | Monitor `logCollectionUploadDataSize`, `logCollectionUploadFailureCount`, and scheduled-task status by deployment and source family. Stale or missing collection telemetry required by an active negative or absence detector must make that detector interval inconclusive and must not be interpreted as absence of the condition; an optional source gap does not invalidate otherwise sufficient required evidence. |
| PRD02-REQ-012 | Enforce least-privilege IAM, privacy masking, bounded metric cardinality, late-arrival handling, parser-drift detection, duplicate detection, ADB-authoritative idempotent routing, and explicit failure behavior for collection, query, alarm, ADB, Streaming, Notifications, Connector Hub, and Function dependencies. Log Analytics may retain searchable duplicate and routing audit events, but it must not decide idempotency or current workflow state. |

## Interfaces

| Interface | Contract |
| --- | --- |
| Oracle Log Analytics collection | Management Agent continuous collection uses a source-entity association for supported ExaDB-D VM guest paths. Database-query based collection uses an approved query and a query-specific freshness expectation. |
| Source metadata | `sourceIdOrName`, `sourceType`, `parserId`, `parserVersion`, `maskPolicyId`, `maskPolicyVersion`, `logGroup`, `retentionPolicy`, `expectedFreshness`, and `coverageClassification` are queryable metadata. |
| Log Analytics detection | Ingest-time labels and five-minute scheduled saved searches post a named metric with rule ID, version, event count or state, bounded dimensions, and a referenceable time window. |
| OCI Monitoring alarm | Alarm thresholds, evaluation periods, severity, and dimensions are version-controlled with the detection rule. Alarm bodies contain a safe summary and links or references to evidence, not raw bodies. |
| OCI Streaming transport/replay stream | The alarm notification is written to a retention-controlled stream for bounded replay and fan-out. Consumers must tolerate at-least-once delivery; Streaming does not own workflow state. |
| OCI Notifications | A parallel alarm destination sends masked operational summaries to approved Slack and email endpoints. Notifications are supervisory and do not replace ADB-authoritative receipt/workflow state or the transport path. |
| Connector Hub and normalizer Function | Connector Hub invokes the normalizer Function from the Streaming path. The Function validates schema, atomically records receipt/idempotency state plus the transactional outbox in ADB, and then emits the normalized event to the AIOps workflow boundary. |
| Log Analytics query API | Evidence Functions use the OCI `LogAnalyticsClient.query` API or equivalent supported SDK/API call with rule-specific filters, entity/source dimensions, bounded time ranges, and asynchronous handling for long-running queries. |

### LogDetectionEvent

The normalized log event is a pointer-rich control-plane record and must exclude raw log bodies.
`evidence-reference` may identify a Log Analytics query, saved
search, Log Explorer URL, query work request, or immutable Object Storage
artifact. ADB authoritatively binds the normalized event to the reference and
its digest; neither Log Analytics nor Object Storage owns workflow state.

```json
{
  "schemaVersion": "1.0",
  "entity": {"id": "stable-entity-id", "type": "database|listener|asm|crs|host|cell"},
  "source": "exact-source-id-or-documented-source-name",
  "ruleOrQuery": {"id": "la-rule-or-query-id", "version": "immutable-version"},
  "eventTime": "RFC3339",
  "ingestTime": "RFC3339",
  "signature": "masking-safe-parsed-signature",
  "dimensions": {},
  "evidenceReference": "immutable-controlled-reference"
}
```

`LogDetectionEvent` follows the program compatibility policy: additive
optional fields require a minor version, while removals, renames, newly
required fields, or narrowed value domains require a major version. Consumers
reject unsupported major versions and preserve unknown optional fields when
relaying an event.

| Field | Required meaning |
| --- | --- |
| `schemaVersion` | Logical contract compatibility version; initial version is `1.0` |
| `entity` | Stable entity identity and type, including the relevant VM cluster, VM, database, listener, ASM, CRS, host, or service resource |
| `source` | Exact Oracle-defined source ID when applicable, otherwise the documented source name, query source, or OCI service |
| `rule/query ID and version` | The ingest label, scheduled detection rule, saved search, or evidence query identifier and immutable version |
| `event-time` | Timestamp parsed from the signal or query result, with an explicit timezone and parse-confidence indicator |
| `ingest-time` | Timestamp at which the signal became available in Log Analytics or the detection was posted, as applicable |
| `signature` | Masking-safe deterministic or pattern signature, never a raw message body |
| `dimensions` | Bounded source, component, severity, environment, cluster, database, host, and rule dimensions |
| `evidence-reference` | Safe pointer to the Log Analytics evidence query or retained artifact, including query time bounds |

## Failure modes

| Failure mode | Required behavior |
| --- | --- |
| Guest path cannot be read | Mark the source unavailable or collection-degraded for that entity, record the reason, and keep detections inconclusive until health recovers. |
| Cell raw-log access is not provided | Mark cell raw logs `unavailable`; do not infer raw-log coverage from ExaCLI or OCI service evidence. |
| ExaCLI is unsupported or denied | Do not create an ExaCLI-derived signal; record the unsupported or denied state and preserve any separately available OCI-service or guest evidence. |
| Logs arrive late | Use the measured delay allowance and overlapping window. A late record may trigger the next scheduled evaluation, with event-time and ingest-time retained separately. |
| Collection telemetry required by an active detector is stale or missing | Mark that source health and detector interval inconclusive. Do not emit a negative absence detection; an unrelated optional source gap does not invalidate sufficient required evidence. |
| Upload failure increases | Alert on `logCollectionUploadFailureCount`, identify affected source and entity dimensions, retain the searchable health event in Log Analytics, and route it through the transport path; ADB remains authoritative for workflow receipt/state. |
| Parser drift or parse failure | Keep the record available with parser failure metadata where possible, suppress only detections that require missing fields, and open a parser-drift signal for review. |
| Detection query times out | Retry within the scheduled-task policy, preserve task status, and mark the interval inconclusive if the result cannot be established. |
| Duplicate alarm or stream delivery | Use a stable idempotency key based on rule version, entity, signature, and detection window; retain one logical event in ADB and emit a bounded duplicate-receipt audit projection to Log Analytics. |
| Cardinality exceeds policy | Drop or coarsen only nonessential dimensions according to a versioned policy, preserve the bounded event, and record the cardinality action. |
| IAM or endpoint permission failure | Fail closed for collection, query, and routing; expose the permission error to authorized operators without leaking credentials or raw payloads. |
| Notifications or Streaming unavailable | Keep the detection metric and alarm state, retry the transport path, and mark Slack/email delivery independently degraded. Never treat notification delivery as detection success or as a substitute for ADB receipt state. |

## Acceptance criteria

| ID | Acceptance criterion |
| --- | --- |
| PRD02-AC-001 | A reviewed coverage registry contains every required ExaDB-D surface, uses only `directly collectible`, `database-query based`, `OCI-service exposed`, `ExaCLI-derived`, and `unavailable` in its classification field, and shows a reason and validation timestamp. |
| PRD02-AC-002 | A representative database, listener, ASM, CRS, and Linux record can be traced from source-entity association to the correct VM cluster, VM, component, and database dimensions without ambiguous ownership. |
| PRD02-AC-003 | The source registry contains `DBAlertLogSource`, `DBAttentionLogSource`, `DBTraceLogSource`, `DBIncidentDumpSource`, `TNSAlertLogSource`, `TNSTraceLogSource`, `ASMDBAlertLogSource`, `ASMDBTraceLogSource`, `CRSDLogSource`, `CRSAlertLogSource`, `CRSDiskmonLogSource`, `LinuxExadataCellAlertlogSource`, `LinuxExadataMSlogSource`, and `LinuxExadataMSTracelogSource` exactly, with parser and policy bindings. |
| PRD02-AC-004 | Documentation and validation artifacts cover database audit/XML, Data Guard, Health Monitor, Linux syslog, secure, audit, and kernel signals without asserting an undocumented source ID, and identify whether each signal is file, query, or service evidence. |
| PRD02-AC-005 | A collected record demonstrates parser version, masking policy version, log group, retention policy, expected freshness, and collection-health metadata; a secret test value is absent from the normalized event and downstream notification. |
| PRD02-AC-006 | A deterministic fatal signature produces exactly one versioned ingest-time label and detection metric with masked, bounded dimensions, and a nonmatching record does not trigger that label. |
| PRD02-AC-007 | Each scheduled saved-search rule runs at five-minute frequency, documents its rate/sequence/flapping/absence/recurrence logic, and detects a record placed near a window boundary using the measured delay allowance and overlap. |
| PRD02-AC-008 | From a controlled Log Analytics ingest timestamp, a critical matching event produces the expected detection metric and alarm within five minutes, with rule ID, version, entity, dimensions, and evidence query reference. |
| PRD02-AC-009 | An alarm delivery is observable in OCI Streaming and in the configured Slack/email notification path; Connector Hub invokes the normalizer Function, the Function commits authoritative receipt/idempotency state and its outbox entry atomically in ADB, and it retrieves bounded evidence through the Log Analytics query API. |
| PRD02-AC-010 | A serialized `LogDetectionEvent` v1.0 contains all nine required fields, has separate event-time and ingest-time values, includes an ADB-bound Log Analytics query or immutable Object Storage evidence reference, and contains no raw log body. A consumer accepts an unknown optional field on a supported major version and rejects an unsupported major version. |
| PRD02-AC-011 | Dashboards or queries show `logCollectionUploadDataSize`, `logCollectionUploadFailureCount`, and scheduled-task status by relevant source/entity; disabling or staling telemetry results in an inconclusive state rather than a clean absence result. |
| PRD02-AC-012 | Fault injection or documented simulation demonstrates least-privilege denial, masking, bounded cardinality, late arrival, parser drift, duplicate delivery, ADB idempotency/outbox failure, Log Analytics projection delay, query timeout, and unavailable Streaming or Notifications behavior without raw-body leakage, duplicate logical detections, or treating Log Analytics as transactional authority. |

## Dependencies

- Oracle Log Analytics tenancy onboarding, log groups, parsers, labels, masking, source-entity associations, retention, saved searches, detection rules, scheduled tasks, and Monitoring metric permissions.
- ExaDB-D VM guest access, Management Agent and Log Analytics plugin health, supported Oracle Linux paths, ADR configuration, and sufficient guest storage for the selected collection scope.
- Database credentials and least-privilege query grants for audit/XML, Data Guard, and Health Monitor evidence where database-query based collection is selected.
- OCI Monitoring custom detection metrics and alarms, OCI Streaming and Queue
  transport, OCI Notifications, Connector Hub, OCI Functions, the existing
  Oracle Autonomous Database (ADB) for authoritative receipt/idempotency and
  transactional outbox state, Object Storage for immutable large exported
  evidence, and the AIOps framework normalizer boundary.
- OCI IAM policies and dynamic groups for Log Analytics collection, scheduled detection tasks, alarm destinations, Streaming publish, Connector Hub invocation, Function execution, and evidence queries.
- A measured ingest-delay baseline per source family and deployment, plus a controlled test corpus for parser and detection validation.
- Deployment-specific confirmation of ExaCLI availability and permitted commands; no dependency may assume customer access to cell raw files.

## Success metrics

- At least 95 percent of validated, supported ExaDB-D VM guest sources meet their declared freshness target over a rolling 30-day period.
- At least 99 percent of critical detections that are ingested into Log Analytics meet the five-minute detection target, measured from Log Analytics ingest-time to alarm creation.
- 100 percent of detection events include schema version, source, entity, rule/query version, event-time, ingest-time, signature, bounded dimensions, and evidence-reference.
- 100 percent of normalized events and Slack/email summaries contain no raw log bodies and no unmasked secret test values.
- Duplicate logical detections remain below 0.1 percent in replay and at-least-once delivery tests.
- Every source required by an active detector whose collection telemetry is stale or missing is represented as inconclusive in operator views and is not counted as a clean absence result; optional gaps remain visible without invalidating sufficient required evidence.
- Scheduled-task success, upload data size, and upload failure count are visible by deployment and source family, with parser-drift and IAM failures actionable by an operator.

## Out of scope

- Capturing, collecting, or ingesting all Exadata logs, all cell raw logs, or any source that the deployment does not explicitly expose.
- Claiming that ExaCLI output is equivalent to raw cell-log collection.
- Automated remediation, database changes, listener restarts, CRS actions, or storage operations.
- Replacing OCI Database Management, OCI Monitoring, OCI Events, Data Guard Broker, Exadata service health, or existing incident-management systems.
- Full-text replication of raw log bodies into OCI Streaming, Notifications, AIOps events, or customer ticket payloads.
- Unbounded per-message custom metrics, high-cardinality dimensions, or customer-specific parser changes without versioning and review.
- Universal freshness, latency, retention, or parser behavior across every ExaDB-D release, topology, region, or tenancy.

## References

- [Oracle-defined Sources](https://docs.oracle.com/en-us/iaas/log-analytics/doc/oracle-defined-sources.html)
- [Log Analytics Terms and Concepts](https://docs.oracle.com/en-us/iaas/log-analytics/doc/logging-analytics-terms-concepts.html)
- [Set Up Continuous Log Collection Using Management Agent](https://docs.oracle.com/en-us/iaas/log-analytics/doc/continuous-log-collection-form-your-hosts.html)
- [Set Up OS Command Collection](https://docs.oracle.com/en-us/iaas/log-analytics/doc/os-command-collection.html)
- [Manage Detection Rules](https://docs.oracle.com/en-us/iaas/log-analytics/doc/manage-detection-rules.html)
- [Use Detection Rules to Capture Events and Alert](https://docs.oracle.com/iaas/log-analytics/doc/use-detection-rules-capture-events-and-alert.html)
- [Create a Schedule to Automatically Run a Saved Search Query](https://docs.oracle.com/en-us/iaas/log-analytics/doc/create-schedule-run-saved-search.html)
- [Create Alerts for Detected Events](https://docs.oracle.com/iaas/log-analytics/doc/create-alerts-detected-events.html)
- [Selecting a Stream as the Notification Destination for an Alarm](https://docs.oracle.com/en-us/iaas/Content/Monitoring/Tasks/create-edit-alarm-notification-stream.htm)
- [LogAnalyticsClient query API](https://docs.oracle.com/en-us/iaas/tools/python/latest/api/log_analytics/client/oci.log_analytics.LogAnalyticsClient.html)
- [Exadata Database Service on Dedicated Infrastructure Technical Architecture](https://docs.oracle.com/en/engineered-systems/exadata-cloud-service/ecsid/all_diagrams.html)
- [Exadata Database Service on Dedicated Infrastructure REST APIs](https://docs.oracle.com/en/engineered-systems/exadata-cloud-service/rest.html)
