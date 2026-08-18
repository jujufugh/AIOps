# Database Signal and Evidence Fabric

**Status:** local evidence and capability contracts implemented; live OCI
collectors and deployment integrations target-only

**Primary target:** Exadata Database Service on Dedicated Infrastructure (ExaDB-D)

**Compatibility target:** Oracle Base Database Service

## Problem

The AIOps framework needs a database-first evidence fabric that can answer three
questions consistently: what database component is affected, which signals are
trustworthy now, and which historical evidence explains the condition. ExaDB-D
is the primary deployment because an operational database incident crosses
database, RAC, VM cluster, host, Exadata infrastructure, and cell boundaries.
Base Database must use the same contracts and degrade only where the provider
does not expose the corresponding topology or metric.

Today, an alarm or log record can be detached from the CDB, PDB, instance,
cluster, or owner that gives it meaning. Database Management, Ops Insights,
Log Analytics, AWR, and ADDM also have different collection cadences,
entitlement gates, retention, and regional behavior. Treating all data as
equally current would turn delayed analytics into false outage evidence or
silently present unavailable Full features as if they were collected.

This PRD defines the normalized database target profile and immutable evidence
bundle that the collector, detector, planner, verifier, and problem-management
workflow will consume. The design is database-first, region-scoped, explicit
about freshness, and honest about capability gaps.

## Business value

- Reduce time to identify whether an incident is in the database service,
  guest VM, VM cluster, Exadata, cell, application, or a shared dependency.
- Give operators one traceable evidence packet for outage triage, RCA,
  capacity planning, and recurring problem management.
- Make ExaDB-D operational coverage reusable for compatible Base Database
  estates without inventing provider metrics.
- Prevent false recovery and false escalation caused by stale, delayed, or
  entitlement-gated telemetry.
- Preserve service objectives, ownership, tags, and regional boundaries so
  automation can route safely and human approvals can be scoped correctly.

## Personas

| Persona | Need from the fabric |
| --- | --- |
| DBA or database SRE | Correlate CDB/PDB, RAC, instance, session, wait, storage, Data Guard, and job evidence for an active incident. |
| Exadata platform operator | See VM cluster, host, Exadata, cell, CPU, storage, I/O, interconnect, and maintenance context. |
| Application SRE | Relate database symptoms to service objectives, application ownership, tags, logs, traces, and deployment context. |
| Capacity or FinOps analyst | Use Ops Insights forecasts and capacity dimensions without treating them as real-time health signals. |
| AIOps agent and verifier | Consume typed, freshness-aware evidence and return an inconclusive result when required telemetry is stale or missing. |
| Governance and support reviewer | Verify the management tier, licenses, source provenance, IAM scope, retention, and evidence lineage. |

## User journeys

The canonical primary journeys are the same four journeys used by the program
index and traceability matrix:

1. **Listener outage remediation.** Resolve the DatabaseTargetProfile and
   correlate listener, service registration, CDB/PDB, RAC instance, host,
   cluster, application, maintenance, and Log Analytics evidence into one
   EvidenceBundle before proposing a bounded recovery.
2. **FRA/archiver prevention and recovery.** Combine current DBM FRA,
   archive-destination, redo, backup, Data Guard, and eligible log evidence
   with capacity forecasts. Predictive sources inform prevention but do not
   become an immediate outage trigger.
3. **SQL/wait diagnosis.** Present DB time, CPU and wait deltas, blockers,
   limits, SQL/object context, workload baselines, and explicit capability
   gaps. SQL Insights, AWR, and ADDM remain historical enrichment.
4. **Exadata cell/ASM/CRS diagnosis and escalation.** Preserve the CDB/PDB,
   RAC, VM cluster, host, Exadata infrastructure, cell, ASM, and CRS topology;
   mark unsupported or stale collection explicitly and escalate when the
   journey's required evidence cannot be satisfied.

Before diagnostic evidence collection, the evidence correlator selects and
binds a versioned required evidence profile from the registered target
capabilities, canonical journey, and normalized incident source. The planner
and evaluator validate that same profile ID and digest; they cannot replace or
weaken it. A verifier compares fresh pre-action and post-action evidence for at
least five minutes. A successful API call, dry-run, action accepted status, or
function invocation cannot resolve an incident.

## Scope

### Target and boundary

- ExaDB-D is the primary target; Base Database is compatible where its
  provider model supports the same contract fields.
- A DatabaseTargetProfile is region-scoped because Database Management
  cross-region monitoring is unavailable. A control plane must not resolve or
  merge a target's live evidence across OCI regions; cross-region relationships
  are references for inventory and disaster-recovery context only.
- The topology model represents the database service, CDB, PDB, RAC database,
  RAC instance, host, VM cluster, Exadata infrastructure, and Exadata cell.
  Missing or inapplicable levels are represented as `unavailable` or
  `not_applicable`, never inferred as healthy.
- Profiles carry compartment, tenancy, OCIDs, region, lifecycle state,
  display names, owner/team, environment, application/service, cost center,
  and OCI freeform/defined tags. Tags are evidence dimensions and routing
  inputs, not authorization by themselves.
- Profiles carry service objectives for availability, latency, freshness,
  capacity headroom, RPO/RTO where relevant, and stabilization windows.

### Capability and source boundary

- Database Management Full in the `oracle_oci_database` namespace is preferred
  for operational detection, diagnostics, alarms, and verification.
- Database Management Basic is supported as an explicit degraded profile. It
  must expose only metrics confirmed available for the target and mark all
  Full-only metrics as `unsupported`, `not_entitled`, or `not_collected` with
  a reason. There is no silent downgrade.
- PDB monitoring is supported for Oracle Database 19c and later and requires
  Full management on the associated CDB.
- Full management on Standard Edition does not provide Performance Hub, Alert
  Logs, or AWR Explorer features. The bundle must preserve those gaps.
- Ops Insights capacity, data-flow, collection-health, SQL Insights, AWR Hub,
  and ADDM Spotlight are modeled as separate capabilities with their own
  entitlements and freshness.
- Log Analytics coverage is deployment-tested by source, entity, parser, and
  deployment coverage. Candidate source families include database alert and
  trace/incident logs, listener and TNS logs, ASM and CRS logs, host/VM logs,
  and Exadata cell and management-server logs where the required collection
  agent, source definition, parser, IAM, and network path exist. The fabric
  must not promise capture of all Exadata logs.

### Retention and freshness boundary

- Database Management metrics can drive OCI Monitoring alarms only at valid
  alarm intervals of 5 minutes or greater. DBM evidence retention for this
  PRD is 90 days.
- Freshness is evaluated as `observedAt`, `collectedAt`, `ingestedAt`,
  `availableAt`, and `ageSeconds`; a source-specific `freshnessSloSeconds`
  and `staleAfterSeconds` are required. A source may be `fresh`, `late`,
  `stale`, `missing`, `unsupported`, or `not_entitled`.
- Ops Insights provides DaysToReachHighUtilization and
  DaysToReachLowUtilization, Exadata CPU/STORAGE/MEMORY/IOPS/THROUGHPUT,
  DataFlowDelayInHrs, MetricCollectionErrors, and capacity views for CPU,
  storage, memory, and I/O. These are delayed analytics, not live outage
  evidence.
- SQL Insights collections occur every 30 minutes but are presented daily.
  SQL Insights is therefore not an immediate outage trigger; it is historical
  enrichment and problem-management evidence.
- AWR Hub source snapshots are retained for 25 months when the AWR Hub
  capability and licensing prerequisites are met. ADDM Spotlight is available
  only when Oracle Diagnostics Pack and its target/version prerequisites are
  met.

## Requirements

| ID | Requirement |
| --- | --- |
| **PRD01-REQ-001** | Define a versioned `DatabaseTargetProfile` contract with region-scoped identity, resource OCIDs, lifecycle, ownership/tags, service objectives, topology, DBM tier, provider/version/edition, Ops Insights/AWR/ADDM entitlements, Log Analytics source coverage, and per-source freshness policy. |
| **PRD01-REQ-002** | Define a versioned `EvidenceBundle` contract with incident/correlation IDs, profile reference, source precedence, evidence records, observed/collected/ingested/available timestamps, freshness state, capability state, retention/expiry, and references to immutable raw evidence without embedding raw log bodies in normalized records. Store the authoritative bundle manifest, object reference, digest, ownership, access classification, and retention metadata in ADB; store immutable large raw evidence in Object Storage. |
| **PRD01-REQ-003** | Resolve and preserve the ExaDB-D topology chain for database service, CDB, PDB, RAC database, RAC instance, host, VM cluster, Exadata infrastructure, and cell; support Base Database-compatible levels and explicit unavailable/not-applicable states. |
| **PRD01-REQ-004** | Prefer Database Management Full in `oracle_oci_database` for detection and verification, and implement an explicit Basic degradation matrix containing `MonitoringStatus`, `CpuUtilization`, `CurrentLogons`, `ExecuteCount`, `ParseCount`, `StorageAllocated`, `StorageUsed`, `StorageUtilization`, `TransactionCount`, `UserCalls`, `OcpusAllocated`, and `EcpusAllocated`. |
| **PRD01-REQ-005** | Define the Full metric catalog for DBTime, CPUTime, WaitTime, BlockingSessions, Sessions, Processes, ProcessLimitUtilization, SessionLimitUtilization, MemoryUsage, IOPS, IOThroughput, LogicalBlocksRead, FRAUtilization, FRASpaceLimit, UsedFRASpace, ReclaimableFRA, NonReclaimableFRA, ApplyLag, TransportLag, RedoApplyRate, RedoGenerationRate, EstimatedFailoverTime, RAC GC receive times/blocks, InterconnectTraffic, and backup/recovery/tablespace/object/job metrics. |
| **PRD01-REQ-006** | Enforce entitlement gates: PDB monitoring requires Oracle Database 19c+ and Full management on the associated CDB; Standard Edition Full gaps for Performance Hub, Alert Logs, and AWR Explorer remain visible; AWR/ADDM evidence requires its licensing and target/version gates; no capability may silently downgrade. |
| **PRD01-REQ-007** | Model Log Analytics coverage by source, entity, parser, deployment coverage, collection status, freshness, and detection eligibility for tested database, listener/TNS, ASM/CRS, host/VM, cell, and management-server sources. Late or missing ingestion must be detectable and must not be treated as a healthy zero-result search. |
| **PRD01-REQ-008** | Model Ops Insights `DaysToReachHighUtilization`, `DaysToReachLowUtilization`, Exadata CPU/STORAGE/MEMORY/IOPS/THROUGHPUT, `DataFlowDelayInHrs`, `MetricCollectionErrors`, and CPU/storage/memory/I/O capacity evidence as delayed analytics; model SQL Insights as 30-minute collection presented daily and prohibit it as an immediate outage trigger. |
| **PRD01-REQ-009** | Enforce source precedence: current DBM/OCI Monitoring and OCI Database Service Events are primary for health and outage state; deployment-tested Log Analytics is primary for log signatures; topology/resource metadata is authoritative for identity; Ops Insights, SQL Insights, AWR, and ADDM enrich historical analysis according to freshness and entitlement state. Conflicts must be retained and flagged, not silently reconciled. |
| **PRD01-REQ-010** | Enforce DBM alarm intervals of 5 minutes or greater, DBM evidence retention of 90 days, source-specific stale semantics, and a verifier rule that stale or missing telemetry required by the bound evidence profile is inconclusive. Missing or stale optional enrichment is recorded but does not block a decision whose required evidence is satisfied. Duplicate or late events must be idempotent through ADB-authoritative receipt and workflow state and cannot cause repeat execution; Log Analytics may receive a searchable duplicate-receipt event but cannot decide idempotency. Only fresh post-action evidence sustained for the service objective, with a minimum five-minute stabilization window, can resolve an incident. |

## Interfaces

### DatabaseTargetProfile contract

```json
{
  "schemaVersion": "1.0",
  "profileId": "dbtp/<region>/<resource-ocid>",
  "region": "us-phoenix-1",
  "resource": {"ocid": "...", "type": "exadb-d-database", "compartmentId": "..."},
  "provider": {"service": "ExaDB-D", "databaseVersion": "19c", "edition": "EE"},
  "topology": {
    "databaseService": {"ocid": "...", "state": "available"},
    "cdb": [{"ocid": "...", "state": "available"}],
    "pdb": [{"ocid": "...", "state": "available"}],
    "racDatabase": {"ocid": "...", "state": "available"},
    "instances": [{"ocid": "...", "state": "available"}],
    "hosts": [{"ocid": "...", "state": "available"}],
    "vmCluster": {"ocid": "...", "state": "available"},
    "exadata": {"ocid": "...", "state": "available"},
    "cells": [{"ocid": "...", "state": "available"}]
  },
  "ownership": {"team": "database-sre", "service": "orders", "tags": {}},
  "serviceObjectives": {"availability": 0.999, "stabilizationSeconds": 300},
  "capabilities": {
    "dbmTier": "full",
    "opsInsights": {"enabled": true, "sqlInsights": true},
    "awr": {"enabled": true, "retentionMonths": 25},
    "addm": {"enabled": false, "reason": "license-or-target-gate"},
    "logAnalytics": {"sources": []}
  },
  "freshnessPolicy": {"dbmStaleAfterSeconds": 900, "opsInsightsStaleAfterSeconds": 172800}
}
```

### EvidenceBundle contract

```json
{
  "schemaVersion": "1.0",
  "bundleId": "eb/<incident-id>/<sequence>",
  "incidentId": "inc-...",
  "correlationId": "corr-...",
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
  "sourcePrecedence": ["dbm", "database-events", "log-analytics", "ops-insights", "sql-insights", "awr", "addm"],
  "evidence": [{
    "source": "dbm",
    "entityRef": "...",
    "metricOrQuery": "DBTime",
    "value": 12.4,
    "unit": "seconds",
    "observedAt": "2026-07-17T12:00:00Z",
    "collectedAt": "2026-07-17T12:00:18Z",
    "ingestedAt": "2026-07-17T12:00:23Z",
    "availableAt": "2026-07-17T12:00:25Z",
    "freshness": "fresh",
    "capability": "full",
    "rawEvidenceRef": "object://evidence/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }],
  "retention": {"expiresAt": "2026-10-15T12:00:00Z"},
  "assessment": {"state": "actionable|inconclusive|historical", "conflicts": []}
}
```

### Source precedence and freshness

The collector must retain source timestamps and classify freshness independently
of receipt time. Current DBM and OCI Monitoring samples are eligible for
real-time health only when within the target's DBM freshness SLO. Log Analytics
is eligible for signature detection only after the source is deployed, entity
is resolved, parser is verified, and ingestion is within the detection SLO;
scheduled searches run every five minutes with overlap for late arrival. A
late-arrival window must be marked late rather than missed. Ops Insights,
SQL Insights, AWR, and ADDM are historical or capacity evidence unless a
separate source-specific contract explicitly grants current-health use.

Conflicting fresh observations are preserved with both source identities and
timestamps. A lower-precedence source cannot overwrite a higher-precedence
source, and a stale higher-precedence source cannot suppress a fresh
lower-precedence diagnostic signal. Missing telemetry is an observability
condition and never becomes `healthy`.

Before diagnostic evidence collection, the evidence correlator selects and
binds the journey's versioned `requiredEvidenceProfile` using only the target
profile, canonical journey, and normalized incident source. It classifies each source as
`required_current`, `required_if_eligible`, `optional_enrichment`, or
`unavailable`. Stale or missing required evidence produces `inconclusive`.
Unavailable or stale optional enrichment is retained as a coverage gap but
does not block diagnosis when every required current source is fresh. The
profile ID and digest are fixed before collection. The planner and evaluator
validate that same binding and cannot replace or weaken it after evidence is
observed or an action begins.

## Failure modes

| Failure | Required behavior |
| --- | --- |
| Cross-region lookup requested | Reject live cross-region aggregation for DBM evidence; retain a region-scoped profile and return an explicit boundary error. |
| Basic DBM target | Publish the Basic metric set, mark Full metrics unavailable, lower diagnostic confidence, and route to degraded handling without claiming Full coverage. |
| PDB is pre-19c or CDB is not Full | Mark PDB monitoring unsupported/not entitled and do not infer PDB health from CDB health. |
| Standard Edition Full feature gap | Mark Performance Hub, Alert Logs, and AWR Explorer unavailable; preserve remaining evidence. |
| AWR or ADDM gate fails | Record license, target, or version reason; do not fabricate snapshots, ADDM findings, or retention. |
| Log source not deployed or parser fails | Mark source coverage unavailable, emit collection-health evidence, and do not convert an empty search into zero incidents. |
| Ops Insights data flow is delayed | Record `DataFlowDelayInHrs` and classify capacity/SQL evidence as stale or historical; never use it as an immediate outage trigger. |
| Metric collection errors | Record `MetricCollectionErrors` with source metric and error category; downgrade confidence and escalate telemetry health. |
| Duplicate or late event | Deduplicate by stable source/resource/time-window identity; preserve occurrence history and prevent repeat execution. |
| Successful API call without recovery telemetry | Keep the incident unresolved or inconclusive. A dry-run, successful API, action accepted status, or function invocation is not recovery evidence. |
| Retention expiry | Mark evidence expired after 90 days for DBM or the source's documented retention; preserve the bundle manifest and expiry reason. |

## Acceptance criteria

| ID | Acceptance criterion |
| --- | --- |
| **PRD01-AC-001** | A schema validation fixture accepts a complete region-scoped DatabaseTargetProfile and rejects one missing region, ownership, DBM tier, or freshness policy. |
| **PRD01-AC-002** | A schema validation fixture accepts an EvidenceBundle with provenance, ADB-authoritative manifest metadata, and immutable Object Storage raw-evidence references/digests, and rejects a normalized evidence record containing a raw log body or missing observed/collected timestamps. |
| **PRD01-AC-003** | An ExaDB-D fixture resolves CDB, PDB, RAC, instance, host, VM cluster, Exadata, and cell relationships; a Base Database fixture records unsupported topology levels without marking them healthy. |
| **PRD01-AC-004** | A Basic-capability fixture exposes every named Basic metric and returns explicit unsupported/not-entitled states for Full metrics; a Full fixture exposes the Full catalog and identifies `oracle_oci_database` as its namespace. |
| **PRD01-AC-005** | Metric catalog validation finds every named DBTime, CPUTime, WaitTime, session/process, memory/I/O, FRA, Data Guard, RAC/interconnect, backup/recovery, tablespace, object, and job metric with an entity, unit, source, and freshness policy. |
| **PRD01-AC-006** | Capability fixtures show PDB monitoring only for 19c+ with Full CDB management, show Standard Edition Full gaps for Performance Hub/Alert Logs/AWR Explorer, and prevent AWR/ADDM evidence when licensing or target/version prerequisites fail. |
| **PRD01-AC-007** | Log Analytics validation rejects a source with no deployment coverage or parser, identifies source/entity/parser/freshness for a covered source, detects late arrival using five-minute overlapping searches, and distinguishes skipped collection from zero results. |
| **PRD01-AC-008** | Ops Insights fixtures expose the named forecast, Exadata, data-flow, collection-error, and capacity metrics; SQL Insights is timestamped at 30-minute collection cadence, marked daily presentation/historical, and cannot satisfy an immediate outage-trigger rule. |
| **PRD01-AC-009** | A precedence test keeps DBM/Events health, tested Log Analytics signatures, topology metadata, and historical analytics in their defined source order while retaining conflicting fresh observations for review. |
| **PRD01-AC-010** | Freshness and retention tests enforce DBM alarm intervals of at least five minutes, 90-day DBM retention, five-minute minimum stabilization, inconclusive stale/missing required telemetry, non-blocking optional enrichment gaps, and ADB-authoritative idempotent duplicate/late-event handling; a Log Analytics projection cannot replace or override that state, and no weak signal resolves an incident. |

## Dependencies

- OCI Monitoring and Database Management APIs, IAM policies, and the
  `oracle_oci_database` metric namespace.
- OCI Database Service Events for database, listener, cluster, and availability
  state transitions.
- ExaDB-D and Base Database inventory APIs plus Resource Search/tag metadata.
- Ops Insights enablement and collection pipelines for database, host, and
  Exadata capacity; SQL Insights; AWR Hub; and ADDM Spotlight where entitled.
- Log Analytics agents, source definitions, entities, parsers, scheduled
  searches, and tested deployment coverage for each supported log family.
- The existing Oracle Autonomous Database (ADB) for authoritative bundle
  manifests, references, digests, retention metadata, and idempotency state;
  Object Storage for immutable large raw evidence and bundle artifacts; and Log
  Analytics for searchable operational/audit projections only.
- The existing normalized event envelope, incident state, detector, planner,
  verifier, and governed execution contracts in this demo.
- Oracle Diagnostics Pack and target/version prerequisites for ADDM Spotlight;
  applicable Database Management and Ops Insights subscriptions and IAM
  permissions for the selected target.

## Success metrics

- At least 95% of ExaDB-D incident bundles resolve the affected topology chain
  to the database and instance level, with an explicit state for every missing
  level.
- 100% of bundles state region, owner/team, tags, DBM tier, entitlement gates,
  source precedence, and freshness state.
- 100% of Basic-only bundles identify unavailable Full evidence rather than
  silently presenting a reduced catalog as complete.
- At least 95% of eligible DBM and Log Analytics detection evidence is within
  its configured freshness SLO; the remainder is visibly late, stale, or
  missing.
- Zero incidents resolved solely by a stale/missing signal, SQL Insights daily
  data, a dry-run, successful API response, or function invocation.
- 100% of DBM alarm definitions use a valid interval of 5 minutes or greater,
  and retained DBM evidence is queryable for 90 days.
- Capacity and problem-management users can distinguish current outage
  evidence from Ops Insights, SQL Insights, AWR, and ADDM historical evidence
  without manual source interpretation.

## Out of scope

- Implementing live OCI collectors, API clients, alarms, parsers, agents, or
  Terraform resources.
- Cross-region live DBM monitoring, cross-region evidence joins, or treating
  replicated disaster-recovery inventory as current regional health.
- Promising complete Exadata log capture without deployment-tested source and
  parser coverage.
- Treating Ops Insights forecasts, SQL Insights, AWR, or ADDM as substitutes
  for current DBM/Monitoring/Events outage detection.
- Granting licenses, enabling Database Management Full, enabling Ops Insights,
  purchasing Diagnostics Pack, or changing customer database configuration.
- Generic SQL execution, arbitrary shell execution, session termination,
  database parameter changes, storage changes, or other remediation actions.
- Replacing the repository README, PRD index, tests, implementation code, or
  other worker-owned documents.

## References

- [Database Management metrics and options](https://docs.oracle.com/en-us/iaas/database-management/doc/database-management-metrics.html)
- [Enable Database Management for Oracle Cloud Databases](https://docs.oracle.com/en-us/iaas/database-management/doc/enable-database-management-oracle-cloud-databases.html)
- [Oracle Base Database metrics](https://docs.oracle.com/en/cloud/paas/base-database/catalog/oracle-base-database-service.pdf)
- [OCI Database Management policy and permissions](https://docs.oracle.com/en-us/iaas/database-management/doc/policy-details-database-management.html)
- [OCI Database Service Events](https://docs.oracle.com/en/cloud/paas/base-database/events/)
- [Ops Insights metrics](https://docs.oracle.com/en-us/iaas/operations-insights/doc/metrics.html)
- [Ops Insights capacity planning](https://docs.oracle.com/en-us/iaas/operations-insights/doc/capacity-planning.html)
- [Ops Insights SQL Insights](https://docs.oracle.com/iaas/operations-insights/doc/sql-insights.html)
- [Ops Insights AWR Hub](https://docs.oracle.com/en-us/iaas/operations-insights/doc/awr-hub.html)
- [Ops Insights ADDM Spotlight](https://docs.oracle.com/en-us/iaas/operations-insights/doc/addm-spotlight.html)
- [Performance Hub features](https://docs.oracle.com/en-us/iaas/performance-hub/doc/perf-hub-features.html)
- [OCI Log Analytics overview](https://docs.oracle.com/en-us/iaas/log-analytics/home.htm)
- [OCI Monitoring overview and alarm intervals](https://docs.oracle.com/en-us/iaas/Content/Monitoring/Concepts/monitoringoverview.htm)
