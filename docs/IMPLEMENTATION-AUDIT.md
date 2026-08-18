# PRD00–PRD05 Local Implementation Audit

**Audit date:** 2026-07-31  
**Scope:** current repository state under `oci-aiops-framework-demo`  
**Goal evaluated:** meaningful implementation has started for PRD00 through
PRD05  
**Not evaluated as complete:** production OCI deployment or full conformance
with every live-service acceptance criterion

## Verdict

Meaningful, executable implementation has started for every PRD from PRD00
through PRD05. The result is a local, side-effect-free safety and contract
implementation, not a production autonomous-remediation system.

The current repository has:

- 45 authoritative Python modules under `src/oci_aiops_demo`;
- 64 test modules and 583 passing repository tests;
- a generated OCI Function package that is byte-identical to authoritative
  source;
- local executable verticals for evidence, log detection, listener diagnosis,
  governed planning, approval/execution safety contracts, verification, and
  forecast-to-problem composition;
- no live workload-mutation adapter and no enabled Function deployment
  manifest.

## Evidence standard

This audit labels a PRD `started` only when executable source and focused tests
exist for a meaningful vertical slice. A PRD document, Terraform declaration,
sample payload, or passing schema-only test is not sufficient by itself.

Status terms used below:

| Status | Meaning |
| --- | --- |
| `started` | A meaningful executable local slice and direct tests exist. |
| `partial-local` | Some normative behavior is executable, but the complete PRD requirement is not. |
| `target-only` | The behavior requires live OCI services, deployment identity, durable service state, or another adapter not present in the repository. |

## PRD implementation matrix

| PRD | Audit verdict | Executable local slice | Primary evidence | Principal remaining boundary |
| --- | --- | --- | --- | --- |
| PRD00 — Database AIOps program | `started` | The local orchestrator performs normalized dry-run workflow coordination with scoped replay, policy evaluation, explicit approval handling, simulated execution, verification, reporting, and fail-closed state. A cross-PRD listener scenario traverses PRD01–PRD05 without mutating a resource. | [`orchestrator.py`](../src/oci_aiops_demo/orchestrator.py), [`state.py`](../src/oci_aiops_demo/state.py), [`test_aiops_workflow.py`](../tests/test_aiops_workflow.py), [`test_prd01_to_prd05_local_e2e.py`](../tests/test_prd01_to_prd05_local_e2e.py) | Live evidence adapters, ADB state/outbox, Queue/DLQ transport, Object Storage evidence, Log Analytics projections, separately deployed identities, production KPI feeds, live remediation, and rollback are `target-only`. |
| PRD01 — Signal and evidence fabric | `started` | Region-scoped `DatabaseTargetProfile` and immutable `EvidenceBundle` contracts, topology resolution, Basic/Full DBM metric catalogs, entitlement gates, source precedence, freshness, and evidence assessment are executable. | [`evidence_contracts.py`](../src/oci_aiops_demo/evidence_contracts.py), [`database_capabilities.py`](../src/oci_aiops_demo/database_capabilities.py), [`evidence_assessment.py`](../src/oci_aiops_demo/evidence_assessment.py), [`test_evidence_contracts.py`](../tests/test_evidence_contracts.py), [`test_database_capabilities.py`](../tests/test_database_capabilities.py), [`test_prd01_entitlement_acceptance.py`](../tests/test_prd01_entitlement_acceptance.py) | Live DBM, Ops Insights, Log Analytics, inventory, topology, AWR/ADDM, and immutable evidence-storage adapters are `target-only`. |
| PRD02 — Exadata log intelligence | `started` | Deployment-neutral coverage records, exact source registry, source/entity bindings, pointer-only `LogDetectionEvent`, deterministic ingest labels, five-minute scheduled detection logic, collection-health evaluation, evidence queries, and idempotent routing are executable. | [`log_intelligence_contracts.py`](../src/oci_aiops_demo/log_intelligence_contracts.py), [`log_detection_event.py`](../src/oci_aiops_demo/log_detection_event.py), [`log_detection_rules.py`](../src/oci_aiops_demo/log_detection_rules.py), [`scheduled_detection_rules.py`](../src/oci_aiops_demo/scheduled_detection_rules.py), [`collection_health.py`](../src/oci_aiops_demo/collection_health.py), [`test_prd02_registry_acceptance.py`](../tests/test_prd02_registry_acceptance.py), [`test_scheduled_detection_security.py`](../tests/test_scheduled_detection_security.py) | Actual Log Analytics source onboarding, parser/mask deployment, Monitoring alarms, Streaming, Notifications, Connector Hub, Function invocation, IAM, and live query APIs are `target-only`. |
| PRD03 — Incident detection and diagnosis | `started` | A listener-only vertical implements canonical authenticated event intake, event-time correlation, exact listener/service identity, scoped suppression, bound evidence profiles, bounded read-only runbooks, hypotheses, escalation, attestation, and atomic replay. | [`incident_event_contract.py`](../src/oci_aiops_demo/incident_event_contract.py), [`incident_timeline.py`](../src/oci_aiops_demo/incident_timeline.py), [`incident_diagnosis_pipeline.py`](../src/oci_aiops_demo/incident_diagnosis_pipeline.py), [`test_incident_diagnosis_pipeline.py`](../tests/test_incident_diagnosis_pipeline.py), [`test_incident_diagnosis_security_v1e.py`](../tests/test_incident_diagnosis_security_v1e.py) | Other normative signal families, live OCI identity and evidence adapters, cross-process durability, live recovery verification, external escalation delivery, and the complete failure catalog remain `partial-local` or `target-only`. |
| PRD04 — Governed remediation and verification | `started` | An attested PRD03 listener diagnosis is converted atomically into one immutable plan and `PENDING_APPROVAL` decision. Separate local contracts implement typed plans, exact signed grants, default-deny one-time execution authorization, deterministic five-minute verification profiles, replay protection, authenticated snapshots, and reconciliation decisions. | [`governed_remediation_pipeline.py`](../src/oci_aiops_demo/governed_remediation_pipeline.py), [`governed_remediation_plan.py`](../src/oci_aiops_demo/governed_remediation_plan.py), [`governed_approval.py`](../src/oci_aiops_demo/governed_approval.py), [`governed_execution_policy.py`](../src/oci_aiops_demo/governed_execution_policy.py), [`verifier.py`](../src/oci_aiops_demo/verifier.py), [`test_governed_remediation_hardening_v1b.py`](../tests/test_governed_remediation_hardening_v1b.py) | The planner-to-decision composition is planning-only. Managed signing, authenticated DBA identity, separate deployed Functions/IAM, live mutation, rollback, live verification providers, and durable cross-process state are `target-only`. |
| PRD05 — Predictive reliability and problem management | `started` | Purpose-authenticated and ledger-committed forecast, a policy-bound independent corroborating source (DBM history in the tested fixture), and two distinct closed incidents are composed into one immutable non-incident candidate `ProblemRecord`. The pipeline supports CPU, storage, memory, I/O, Exadata IOPS, and throughput; rejects stale or contradictory forecasts; provides semantic replay/CAS conflict handling; and preserves reviewed lifecycle progress. The repository port and caller-supplied feedback-promotion checks are separately executable. | [`predictive_reliability_pipeline.py`](../src/oci_aiops_demo/predictive_reliability_pipeline.py), [`problem_record.py`](../src/oci_aiops_demo/problem_record.py), [`feedback_governance.py`](../src/oci_aiops_demo/feedback_governance.py), [`test_predictive_reliability_pipeline.py`](../tests/test_predictive_reliability_pipeline.py), [`test_problem_record_integrity.py`](../tests/test_problem_record_integrity.py) | Live Ops Insights/DBM history, SQL Insights, actionable insights, AWR Hub, ADDM Spotlight, managed source identities, durable ledgers/outbox/repository, full RCA adapters, and production curator/publisher integrations are `target-only`. |

## Requirement-area audit

### PRD00

- `PRD00-REQ-001` through `REQ-005`: target/profile, evidence, detection, and
  workflow contracts have local implementations. Service integrations and full
  journey coverage remain partial.
- `REQ-006`: exact local signed grants, detached bindings, executor allowlists,
  expiry, and atomic one-time consumption are implemented. Managed signing and
  authenticated DBA identity are not.
- `REQ-007`: local independent verification profiles and inconclusive handling
  are implemented; live action, rollback, and telemetry adapters are not.
- `REQ-008`: recursive redaction, bounded payloads, and controlled evidence
  references are implemented; Vault/IAM/private-storage enforcement is not.
- `REQ-009`: broad local unit, integration, replay, resilience, and security
  tests exist. Deployed OCI failure and end-to-end tests do not.
- `REQ-010`: local incident, timeline, `ProblemRecord`, forecast, and
  feedback-governance contracts exist. Production persistence, publication,
  and KPI feeds do not.

### PRD01

- `PRD01-REQ-001` through `REQ-010` have executable schema, catalog,
  capability, entitlement, precedence, freshness, and verification-policy
  behavior.
- The local implementation proves contract behavior with controlled fixtures;
  it does not prove that a target database exposes, is licensed for, or has
  authorized access to the corresponding OCI data.
- Deployment-specific collectors, topology discovery, evidence retention, and
  raw-evidence persistence remain target-only.

### PRD02

- `PRD02-REQ-001` through `REQ-008`, `REQ-010`, and portions of `REQ-011` and
  `REQ-012` have local registry, event, rule, health, safety, and routing
  behavior.
- `REQ-009` is only a declared Terraform/reference route. No deployed alarm,
  stream, notification, Connector Hub, or Function route has been observed.
- Deployment-tested collection, real parser behavior, live masking, service
  latency, IAM denial, and external dependency failure remain target-only.

### PRD03

- `PRD03-REQ-001` through `REQ-005` and `REQ-008` through `REQ-009` have
  substantial listener-scoped local coverage.
- `REQ-006` is not complete: ORA-00600, ORA-07445, FRA/archiver, database hang,
  blocker/wait, limits, Data Guard, RAC, ASM, CRS, and cell diagnosis are not
  implemented to the same composed pipeline depth.
- `REQ-010` has local verification contracts but no live recovery evidence
  path in the PRD03 listener composition.
- `REQ-011` creates bounded escalation data but does not deliver a live
  notification.
- `REQ-012` has extensive negative and replay tests, but not a complete
  deployed scenario catalog for every signal and dependency.

### PRD04

- `PRD04-REQ-003` through `REQ-006` and `REQ-009` through `REQ-011` have
  substantial local contract or simulation coverage.
- `REQ-001` is logical separation only; separate Functions and IAM identities
  are not deployed.
- `REQ-002` has bounded local diagnostic contracts but no live diagnostic
  adapter.
- `REQ-007` and `REQ-008` define listener/archiver safety behavior; execution
  remains simulated.
- `REQ-009` uses deterministic local providers rather than live DBM,
  Monitoring, Log Analytics, APM, and service probes.
- `REQ-010` makes safe reconciliation decisions but has no live rollback or
  compensation adapter.
- `REQ-012` has local audit data and negative tests; production audit,
  identity, egress, deployment-readiness, and canary proof remain incomplete.

### PRD05

- Portions of `PRD05-REQ-001`, `REQ-003`, `REQ-006` through `REQ-009`,
  `REQ-011`, and `REQ-012` have executable local behavior; the live-service
  portions of those requirements remain outside the local slice.
- `REQ-002` intentionally keeps the live Ops Insights adapter target-only.
- `REQ-004` and `REQ-005` do not yet have SQL Insights or actionable-insight
  adapters.
- `REQ-009` has bounded candidate hypotheses, confidence, counterevidence, and
  gaps, but no complete multi-source production RCA engine.
- `REQ-010` has capability-policy contracts elsewhere in the repository, but
  no live AWR Hub or ADDM Spotlight adapter.
- `REQ-011` has a local gate over caller-supplied
  review/replay/negative/canary/approval/rollback outcomes; it does not
  authenticate or execute those workflows, and no production curator, review
  store, or publisher exists.
- `REQ-012` has strong local stale/replay/CAS/data-minimization negatives, but
  not every live adapter-timeout, model-drift, repository-outage, and policy
  rollback integration scenario.

## Trust and deployment boundary

The following are deliberate blockers, not hidden implementation claims:

1. Local HMAC fixtures do not establish managed Vault/KMS identity.
2. In-memory and injected conditional ports do not establish transactional ADB
   state/outbox durability, Object Storage evidence persistence, Queue/DLQ
   delivery, Log Analytics projection, or cross-process anti-rollback.
3. Terraform declares a fail-closed reference skeleton; it does not deploy the
   Function or Connector route.
4. The Function deployment manifest remains absent until its dependency and
   image supply chain is hash-locked.
5. No source module provides a live OCI workload-mutation adapter.
6. `dry_run=False` does not authorize an OCI mutation.
7. Passing local tests does not prove target tenancy IAM, topology, licensing,
   service limits, connectivity, or operational rollback.

## Verification record

The final local verification command was:

```bash
PYTHONPATH=src:. PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest \
  tests.test_predictive_reliability_pipeline \
  tests.test_function_packaging \
  tests.test_documented_contracts -v

PYTHONPATH=src:. PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s tests -q

PYTHONDONTWRITEBYTECODE=1 python3 -m compileall -q \
  src functions/aiops-agent tests

git diff --check -- .
```

Results:

- 21 focused PRD05/package/documented-contract tests passed;
- 583 of 583 repository tests passed;
- Python compilation passed;
- whitespace/error-marker validation passed;
- `src/oci_aiops_demo/predictive_reliability_pipeline.py` and its generated
  Function-package copy are byte-identical at SHA-256
  `4df679fd3244fb6dd473e4ce8b3886718422d991b9ca35f8f07c90fc3dad81dd`;
- independent correctness and trust-boundary rereviews reported no remaining
  executable local blocker in the final PRD05 delta.

## Next implementation sequence

The next work should deepen production-relevant seams in dependency order:

1. add authenticated, read-only OCI target/profile and evidence adapters;
2. provide durable ADB implementations for the existing state, transactional
   outbox, lease, replay, and anti-rollback ports; add Object Storage evidence,
   Queue/DLQ delivery, and post-commit Log Analytics projection adapters;
3. expand PRD03 beyond the listener slice, beginning with FRA/archiver and the
   remaining database/Exadata signal matrix;
4. add managed approval identity and separately deployed planner, approval,
   executor, and verifier boundaries before any mutation adapter;
5. add live Ops Insights/DBM history and historical-analysis adapters for
   PRD05, keeping them non-incident and non-authorizing;
6. activate pinned CI at the monorepo root and run environment-specific
   deployment, failure-injection, canary, rollback, and recovery-verification
   gates.
