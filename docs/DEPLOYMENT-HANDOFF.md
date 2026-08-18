# OCI AIOps Deployment Handoff

## Local implementation evidence

The demo currently implements and tests bounded, side-effect-free local slices
for PRD01 through PRD05. The project test suite passes with 583 tests. These
slices do not establish complete PRD conformance and intentionally do not
provision OCI resources, make OCI API calls, or enable workload mutation.

| Area | Local contract evidence | Deployment status |
| --- | --- | --- |
| PRD01 evidence fabric | target profiles, provenance-bound evidence, capability checks, verification gates | Local only |
| PRD02 log intelligence | coverage/source bindings, pointer-only events, scheduled detection, health, routing simulation | OCI Log Analytics/Monitoring target-only |
| PRD03 incident diagnosis | normalized events, event-time timelines, suppression, evidence profiles, read-only runbooks | OCI DBM/Events/Log Analytics adapters target-only |
| PRD04 governed remediation | immutable plans, local signed-grant proof, default-deny execution gate, reconciliation | Live mutation disabled |
| PRD05 problem management | immutable problem records, lifecycle governance, caller-supplied feedback-promotion checks, and an authenticated/committed forecast plus policy-bound independent corroboration (DBM history in tests) plus recurrence composition path for CPU, storage, memory, I/O, Exadata IOPS, and throughput | Live Ops Insights/DBM/SQL Insights/actionable-insight/AWR/ADDM adapters, managed identities, governance workflow execution, and durable cross-process ledgers/outbox/repository remain target-only |

## Authorization required before deployment

Do not enable deployment or mutation until the accountable OCI owner supplies
the target tenancy, compartments, regions, supported database targets, change
window, DBA approvers, and approval to create or attach to the following
resources:

- Separate Functions and Dynamic Groups for normalizer, planner/evaluator,
  approval handler, executor, and verifier; least-privilege IAM must be
  reviewed before use.
- Log Analytics source/entity associations, masking policies, log groups,
  parsers, scheduled searches, metrics, and alarms.
- Monitoring, Streaming, Notifications, Connector Hub, Queue/DLQ, Object
  Storage evidence buckets, API Gateway approval ingress, and Log Analytics
  operational/audit projections.
- An existing, separately governed ADB identified by OCID, plus approval to
  apply the versioned control-state schema for conditional checkpoints,
  idempotency, leases/fencing, approval nonces, lifecycle records, evidence
  manifests, and the transactional outbox. Terraform does not create ADB or
  receive database administrator credentials.
- Vault/KMS signing keys and an authenticated DBA approval identity boundary.
- Read-only DBM, service-probe, Audit, topology, Log Analytics, APM, Ops
  Insights, SQL Insights, AWR Hub, and ADDM adapters, including licensing and
  target-capability validation.

## Mandatory live gates

1. Run a target-by-target capability and IAM validation without secrets in
   logs or events.
2. Replay synthetic duplicate, late, stale, unauthorized, parser-drift,
   throttling, DLQ, partial-action, and uncertain-verification cases against
   deployed ADB state while confirming that Queue/Streaming delivery and Log
   Analytics projections cannot override the authoritative row version.
3. Demonstrate independent five-minute recovery evidence for every enabled
   remediation adapter.
4. Validate Vault-backed signing and cross-process durable nonce consumption.
5. Keep all mutation adapters disabled until a change-controlled canary proves
   allowlists, compensation/rollback, audit trail, and escalation behavior.

No local test result is evidence that an OCI target is deployed or authorized.
