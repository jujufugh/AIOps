# Database and Compute Signal Catalog

This is the first operational signal set for the OCI AIOps Framework demo. It
separates discrete incidents from performance indicators because they require
different detection and verification logic.

The local detector recognizes the normalized event name, metric name, error
code, and wait-event dimensions. Live baseline calculation, consecutive-window
evaluation, SQL/session collection, and OCI telemetry verification are target
adapters, not implemented service calls in this repository.

Thresholds below are demonstration starting points, not universal Oracle
recommendations. Production thresholds must use workload baselines, service
objectives, maintenance context, and consecutive evaluation windows.

## Oracle Database critical incidents

| Signal | Primary source | Detection identity | Initial response | Default autonomy |
| --- | --- | --- | --- | --- |
| ORA-00600 internal error | TFA, ADR alert log, Logging Analytics | `ORA-00600` plus argument signature, DB identity, and trace reference | Collect TFA/ADR incident package, correlate OS and workload evidence, open critical incident, prepare Support evidence | A1 diagnostics only; never auto-change database state |
| ORA-07445 exception | TFA, ADR alert log, Logging Analytics | `ORA-07445` plus signal/function signature and trace reference | Collect incident and trace package, correlate repeat signature and recent changes, escalate | A1 diagnostics only |
| Listener connection issue | APM errors, application logs, listener log, DBM status | ORA-12514, ORA-12541, TNS no-listener, refusal/timeouts, service-registration mismatch | Determine whether listener is down, service is unregistered, network is blocked, or database is unavailable | A1 diagnostics; restart plan only after classification |
| Listener down | OCI Database Service Events | `AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN` or `AVAILABILITY.DB_CLUSTER.SCAN_LISTENER.DOWN` | Exclude user action and maintenance, capture listener/CRS state, propose bounded restart | A3 with human approval initially |
| Database instance crash | OCI Database Service Events | `AVAILABILITY.DB_GUEST.CDB_INSTANCE.DOWN` where the event is not user initiated | Correlate alert log, CRS, host health, memory, storage, and recent changes; prepare recovery plan | A3 with DBA approval |
| Archiver hang | OCI Database Service Events and alert log | `HEALTH.DB_CLUSTER.CDB.ARCHIVER_HANG`, ORA-00257, or repeated archive-destination failure | Inspect archive destinations, FRA/file-system capacity, Data Guard transport, and redo rate | A1 diagnostics; corrective action requires approval |
| Database hang | OCI Database Service Events and DBM | `HEALTH.DB_CLUSTER.CDB.DATABASE_HANG` or sustained unresponsive process/session evidence | Capture hang analysis before disruptive action; correlate blockers, I/O, cluster, and host pressure | A1 diagnostics; recovery requires approval |

Cleared events such as `DOWN_CLEARED` close or update the related incident only
after the verifier confirms service health. They do not erase the incident
timeline.

## Oracle Database performance signals

Performance waits are symptoms, not root causes. Detection uses delta wait
time, average and percentile latency, active sessions, affected SQL and
objects, workload class, and deviation from baseline. Idle events are excluded.

| Signal | Evidence and dimensions | Demonstration trigger | Diagnostic focus |
| --- | --- | --- | --- |
| `buffer busy waits` | DB time share, P1/P2/P3, file/block, object, SQL ID, active sessions | Sustained material DB-time share and at least 2x the same workload baseline | Hot blocks, segment headers, right-growing indexes, concurrent access pattern |
| `free buffer waits` | Wait time, DBWR activity, dirty buffers, I/O latency, cache advice | Sustained wait with storage or DBWR pressure; never trigger from count alone | Buffer cache pressure, slow writes, checkpoint behavior, storage latency |
| Session limit | `V$RESOURCE_LIMIT` current/max utilization, ORA-00018, service/PDB | Warning at 85 percent and critical at 95 percent for consecutive windows | Connection leak, pool sizing, inactive sessions, workload spike, configured limit |
| Process limit | `V$RESOURCE_LIMIT` current/max utilization, ORA-00020, host process state | Warning at 85 percent and critical at 95 percent for consecutive windows | Process leak, connection storm, background processes, configured limit |
| `enq: TX` | Blocking chain, lock mode, SQL ID, object/row, transaction age | Blocking impact or wait time breaches the service objective | Row lock contention, uncommitted transaction, duplicate key, ITL or index contention subtype |
| `enq: TM` | Blocking chain, object, DML/DDL context, foreign-key metadata | Sustained blocking with affected business sessions | DML enqueue, DDL conflict, unindexed foreign key |
| `db file sequential read` | Average and p95 latency, file/object, SQL plan, IOPS, read count | Latency or DB-time share deviates materially from workload baseline | Single-block I/O, index access path, storage latency, clustering factor |
| `db file scattered read` | Average and p95 latency, SQL plan, object, scan volume, workload type | Unexpected OLTP scan or abnormal latency; analytical scans require separate baseline | Full scans, partition pruning, plan regression, storage throughput |

The agent must not recommend a database parameter, index, SQL plan, session
termination, or storage change from one wait name alone.

## Exadata cell, ASM, and CRS signals

These signals support the ExaDB-D primary journey. Eligibility depends on the
deployment-tested source, entity association, parser, access path, and
freshness recorded in the database target profile. Missing cell access is an
explicit coverage gap, not evidence of health.

| Signal | Primary source and identity | Initial response | Recovery evidence |
| --- | --- | --- | --- |
| ASM disk group or instance incident | Database Management where exposed; Log Analytics `ASMDBAlertLogSource` and `ASMDBTraceLogSource`; disk group, ASM instance, node, and cluster identity | Correlate disk group state, rebalance, database I/O, CRS, host, and maintenance context; escalate any storage mutation | ASM and disk groups healthy, database I/O and service probes recover, and no continuing eligible signature for five minutes |
| CRS or Clusterware resource incident | OCI Database Service Events; Log Analytics `CRSDLogSource`, `CRSAlertLogSource`, and `CRSDiskmonLogSource`; cluster, node, resource, and service identity | Correlate resource state, membership, listener/service impact, user action, and rolling maintenance | Required CRS resources online, expected services registered, connection probe succeeds, and workload stabilizes |
| Exadata cell alert or management-server incident | Deployment-tested Log Analytics cell sources where directly accessible; OCI-service evidence or read-only ExaCLI evidence otherwise; cell and VM-cluster identity | Preserve the access classification, correlate cell health, I/O latency, ASM, database impact, and platform events, then escalate | Eligible cell evidence clears, ASM/CRS remain healthy, database I/O and application probes recover, and coverage remains fresh |
| Exadata source or parser loss | Log Analytics collection metrics, scheduled-task status, parser version, and target coverage registry | Mark the diagnosis inconclusive for decisions that require the source; use approved alternatives only when the required evidence profile permits them | Collection resumes, parser/entity association validates, delay returns within policy, and an overlapping search covers the gap |

## OCI Compute incidents and performance

| Signal | OCI source | Demonstration trigger | Correlated evidence | Initial action |
| --- | --- | --- | --- | --- |
| CPU utilization | `oci_vmi_resource_utilization.CpuUtilization` or Oracle Cloud Agent metrics | Greater than 85 percent for 5 minutes and above workload baseline | Load, run queue, process CPU, APM latency, error rate, traffic, deployment events | Diagnose; propose bounded pool scaling for stateless tiers |
| Memory utilization | Oracle Cloud Agent `MemoryUtilization` | Greater than 90 percent for 5 minutes, low available memory, or swap growth | RSS/process growth, OOM logs, swap, page faults, application errors | Diagnose leak or capacity pressure; restart/scale only with approval |
| Instance state change | OCI Events and Compute lifecycle state | Unexpected stop, terminate, or failed launch | Audit event, maintenance, instance-pool state, boot diagnostics | Replace or recover according to pool and stateful-resource policy |
| Disk capacity or I/O | Oracle Cloud Agent and service metrics, logs | Capacity above policy or sustained latency/queue pressure | Mount point, filesystem, IOPS, throughput, application and database latency | Clean only allowlisted temporary data or propose storage change |
| Network degradation | VNIC metrics, APM, flow/security logs | Drops, errors, saturation, or dependency timeout anomaly | NSG/security change, route, connection tracking, downstream health | Diagnose; network mutation requires approval |
| Agent or telemetry loss | Monitoring absence, Oracle Cloud Agent/plugin health | Missing expected series beyond the data-delay objective | Instance lifecycle, agent logs, IAM, network path | Treat observability loss as an incident, not healthy state |

Agentless Compute metrics provide hypervisor CPU visibility. Detailed memory,
disk, and operating-system dimensions depend on Oracle Cloud Agent or another
approved host collector.

## Correlation and deduplication

Signals join on resource OCID, database identity, compartment, application or
service tag, trace context, and a bounded event-time window. The detector must:

1. Distinguish planned maintenance and user action from unexpected failure.
2. Group repeated signatures while retaining occurrence counts and timestamps.
3. Open a new incident when the prior incident is closed and recurrence policy
   says the condition is operationally distinct.
4. Keep infrastructure, database, and application symptoms linked without
   prematurely declaring one of them the root cause.
5. Preserve immutable source payload bytes in Object Storage, bind their digest
   and locator to the authoritative decision in ADB, and emit only a redacted
   searchable decision event to Log Analytics after commit.

## Verification requirements

| Incident class | Required recovery evidence |
| --- | --- |
| Listener failure | Listener and service registration healthy, connection probe succeeds, application errors fall, and cleared event is observed when available |
| Database instance crash | Instance and services open in expected role, DBM health recovers, connection probe succeeds, and workload telemetry stabilizes |
| Archiver hang | Archive destinations healthy, redo advances, backlog falls, and no new archiver errors occur during the window |
| Database hang | Responsiveness and service objectives recover, blocking/hang evidence clears, and business transactions succeed |
| Database waits | Wait-time rate and affected-session impact return to baseline without shifting the bottleneck to another critical wait |
| Exadata cell, ASM, or CRS incident | Required cluster and storage components are healthy, database I/O and service probes recover, relevant eligible signatures stop, and source coverage remains fresh |
| Compute CPU or memory | Utilization, latency, errors, and transaction success meet the target for the full stabilization window |

## References

- [OCI Database Service Events](https://docs.oracle.com/en/cloud/paas/base-database/events/)
- [Oracle-defined Log Analytics sources](https://docs.oracle.com/en-us/iaas/log-analytics/doc/oracle-defined-sources.html)
- [ExaDB-D technical architecture](https://docs.oracle.com/en/engineered-systems/exadata-cloud-service/ecsid/all_diagrams.html)
- [Oracle Database wait-event reference](https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/descriptions-of-wait-events.html)
- [Oracle Database enqueue names](https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/oracle-enqueue-names.html)
- [OCI Compute metrics](https://docs.oracle.com/en-us/iaas/Content/Compute/References/computemetrics-topic-available-metrics-oci-vmi-resource-utilization.htm)
