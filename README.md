<h1 align="center">OCI AIOps Framework Sample</h1>

<p align="center">
  <strong>Sample code and reference templates for governed, evidence-driven operations on Oracle Cloud Infrastructure.</strong>
</p>

<p align="center">
  <a href="#business-value">Business Value</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#reference-architecture">Reference Architecture</a> |
  <a href="#how-to-use-this-demo">Use the Demo</a> |
  <a href="#adapt-the-sample">Adapt the Sample</a>
</p>

This repository provides reusable Python examples, OCI event samples, governance
patterns, and infrastructure templates for teams designing an AIOps operating
model on OCI. It focuses on two representative journeys: compute saturation and
database performance degradation.

Run the included scenarios locally to explore the pattern, then adapt the
reference integrations to your own tenancy, security, and operating model.

## Business Value

The framework shows how teams can turn observability signals into governed
operational decisions while keeping people in control of business-impacting
changes.

| Business outcome | Why it matters | How the sample illustrates it |
| --- | --- | --- |
| Faster triage and lower MTTR | Operators need a concise incident picture instead of manually correlating multiple consoles. | A signal is normalized, enriched, classified, and converted into a structured response plan. |
| Safer automation | Operational changes need policy, risk, blast-radius, and approval controls. | The evaluator returns an explicit `APPROVED`, `PENDING_APPROVAL`, or `REJECTED` decision before execution. |
| Less alert fatigue | Teams need to distinguish actionable conditions from raw notifications. | Detection logic classifies the condition and confidence before recommending a response. |
| Repeatable problem management | Incident evidence should support consistent RCA and recurrence analysis. | The workflow produces a structured report, root-cause hypothesis, and problem-management recommendation. |

## Quick Start

Prerequisites:

- Python 3.11 or newer
- Bash and Make

The quick start runs a deterministic local simulation. No Python packages, OCI
credentials, or environment file are required.

```bash
cd oci-aiops-framework-demo
python3 --version
make help
make simulate
make simulate-db
```

The simulation commands print the workflow stages reached for each scenario,
including the signal, detection, response plan, policy decision, execution
status, verification, and incident report.

To try another signal:

```bash
make simulate-signal SAMPLE=samples/alarms/database_archiver_hang.json
```

## Reference Architecture

The reference design separates observability, decision-making, governance, and
durable operational records so each boundary can be secured and evolved
independently.

```mermaid
flowchart LR
    S["OCI signals<br/>Monitoring · Events · APM · Log Analytics · DBM · Ops Insights"]
    T["Event and command transport<br/>Events · Streaming · Queue · Connector Hub"]
    F["OCI Functions<br/>agent entrypoint"]
    A["Agent loop<br/>normalize · collect · detect · plan"]
    G{"Policy and approval"}
    H["Human approval<br/>when required"]
    X["Bounded response"]
    V["Independent verification"]
    R["Incident report<br/>RCA · problem recommendation"]
    D[("Oracle ADB<br/>workflow state · idempotency · outbox")]
    O[("Object Storage<br/>immutable evidence artifacts")]
    L["Log Analytics<br/>redacted searchable projection"]

    S --> T --> F --> A --> G
    G -- "approved" --> X
    G -- "approval required" --> H
    H -- "approved" --> X
    H -- "denied or expired" --> R
    G -- "rejected" --> R
    X --> V --> R
    A --> D
    A --> O
    D --> L
```

The operating model follows four phases:

| Phase | Purpose |
| --- | --- |
| Observability foundation | Collect trustworthy metrics, logs, events, traces, SQL data, and resource context. |
| Detection and triggering | Normalize operational signals and route actionable conditions into the workflow. |
| Autonomous agent loop | Collect evidence, detect, plan, govern, execute within policy, and verify the result. |
| Incident and problem management | Produce an operator-ready report, RCA hypothesis, and problem recommendation. |

For durable data, Oracle ADB is the authority for mutable workflow state and the
transactional outbox. Object Storage holds immutable evidence artifacts. Log
Analytics receives redacted, post-commit operational and audit projections.
Queue and Streaming provide transport rather than system-of-record state.

Explore the detailed [reference architecture](docs/ARCHITECTURE.md),
[component map](docs/diagrams/aiops-codebase-components.svg), and
[agent loop](docs/diagrams/aiops-agent-loop-circle-simplified.svg).

## How to Use This Demo

### Use case 1: Compute saturation

```bash
make simulate
```

The workflow reads
[`compute_cpu_high.json`](samples/alarms/compute_cpu_high.json), classifies the
condition as `compute_saturation`, proposes a `scale_compute_pool` plan, and
sets the policy decision to `PENDING_APPROVAL`. No compute resource is changed.

Use this scenario to discuss:

- correlation across metrics, logs, traces, and resource context;
- policy and blast-radius evaluation;
- human approval for a medium-risk capacity change; and
- the telemetry required to verify recovery.

### Use case 2: Database performance degradation

```bash
make simulate-db
```

The workflow reads
[`database_latency.json`](samples/alarms/database_latency.json), classifies the
condition as `database_response_time`, and proposes read-only collection of SQL,
session, wait, and workload evidence. The policy approves the diagnostic plan,
but diagnostic and dry-run output is not recovery evidence, so the incident
remains unresolved.

Use this scenario to discuss:

- database and application evidence correlation;
- low-risk diagnostic automation;
- DBA-ready recommendations without automatic database changes; and
- incident-to-problem-management handoff.

Additional Database and Compute payloads are available under
[`samples/alarms/`](samples/alarms/). Select any one with
`make simulate-signal SAMPLE=<path>` and use the
[signal catalog](docs/SIGNAL-CATALOG.md) to understand the expected
classification and response pattern.

## Adapt the Sample

1. Add or modify an OCI alarm/event payload under `samples/alarms/`.
2. Extend signal classification in `src/oci_aiops_demo/detector.py`.
3. Define the response template in `src/oci_aiops_demo/planner.py`.
4. Set approval policy in `src/oci_aiops_demo/evaluator.py` and maintain the
   independent evaluator/executor allowlists in `src/oci_aiops_demo/actions.py`.
5. Define independent recovery evidence in `src/oci_aiops_demo/verifier.py`.
6. Add scenario and negative-path tests under `tests/` before connecting a live
   service adapter.

| Start here | Purpose |
| --- | --- |
| [`samples/alarms/`](samples/alarms/) | Example OCI Monitoring alarms and Database Service events. |
| [`src/oci_aiops_demo/`](src/oci_aiops_demo/) | Agent-loop, policy, evidence, verification, and reporting templates. |
| [`functions/aiops-agent/`](functions/aiops-agent/) | Local OCI Functions handler wrapper and packaging example. |
| [`infra/terraform/`](infra/terraform/) | OCI control-plane infrastructure reference. |
| [`infra/adb/`](infra/adb/) | ADB control-state schema and migration guidance. |

## OCI Deployment Reference

The infrastructure and Function directories are reference templates, not a
turnkey production deployment. Before adapting them, review the
[Terraform guide](infra/terraform/README.md),
[ADB schema guidance](infra/adb/README.md), and
[deployment handoff](docs/DEPLOYMENT-HANDOFF.md). Customers must supply
tenancy-specific IAM, network, identity, secrets, retention, approval, rollback,
and operational controls.

## Safety and Governance

- Local execution is dry-run by default and never calls an OCI mutation API.
- Every plan receives an explicit `APPROVED`, `PENDING_APPROVAL`, or `REJECTED`
  policy decision.
- Mutating response types require human approval and default-deny allowlists.
- An incident is not resolved without fresh, scope-bound, independent recovery
  evidence.

## Documentation

- [Reference architecture](docs/ARCHITECTURE.md)
- [Database and Compute signal catalog](docs/SIGNAL-CATALOG.md)
- [Demo and operations runbook](docs/RUNBOOK.md)
- [OCI Functions catalog](docs/FUNCTION-CATALOG.md)
- [ADB-centered persistence decision](docs/adr/0001-adb-centered-persistence.md)
