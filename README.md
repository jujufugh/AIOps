<p align="center">
  <img src="https://royce-fu.com/images/posts/notebooklm/oci-ai-ops-framework-for-cloud-operation-autonomous-resilience.png" alt="OCI AIOps Framework infographic overview" width="100%">
</p>

<h1 align="center">OCI AIOps Framework Demo</h1>

<p align="center">
  <strong>Autonomous resilience for OCI cloud operations: sense, decide, act, verify, and learn.</strong>
</p>

<p align="center">
  <a href="#business-value">Business Value</a> |
  <a href="#demo-storyline">Demo Storyline</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#reference-architecture">Architecture</a> |
  <a href="#oci-deployment-path">Deploy on OCI</a>
</p>

<p align="center">
  <a href="https://www.oracle.com/cloud/"><img alt="OCI" src="https://img.shields.io/badge/OCI-AIOps-F80000?style=for-the-badge"></a>
  <a href="https://royce-fu.com/blog/oci-ai-ops-framework-for-cloud-operation-autonomous-resilience/"><img alt="Autonomous resilience" src="https://img.shields.io/badge/autonomous-resilience-2E7D32?style=for-the-badge"></a>
  <a href="#safety-and-governance"><img alt="Dry-run safe" src="https://img.shields.io/badge/safety-dry--run%20default-1F7A8C?style=for-the-badge"></a>
  <a href="https://github.com/adibirzu/octo-observability-demo"><img alt="OCTO observability demo" src="https://img.shields.io/badge/source-OCTO%20observability-5D6B98?style=for-the-badge"></a>
  <a href="#quick-start"><img alt="Python" src="https://img.shields.io/badge/python-3.11+-155EEF?style=for-the-badge"></a>
  <a href="#implementation-status"><img alt="Reference architecture" src="https://img.shields.io/badge/scope-reference%20architecture-6B7280?style=for-the-badge"></a>
</p>

## Business Value

The OCI AIOps Framework Demo shows how cloud operations can move from alert handling to autonomous resilience. The business objective is not to replace operations teams. It is to compress the time between signal, understanding, action, and learning while keeping governance and human approval in the workflow.

AI Ops turns observability into a decision system:

| Business outcome | Why it matters | What this demo proves |
| --- | --- | --- |
| Lower mean time to resolution | Operators spend less time assembling context across consoles, logs, metrics, traces, and database signals. | An alarm payload is enriched into correlated evidence, classified, and converted into a remediation plan. |
| Faster incident triage | Teams need a shared incident story before they can act confidently. | The agent loop produces a timeline, impact summary, action log, and RCA-style report. |
| Safer automation | Enterprises need automation that understands risk, approval, and blast radius. | Evaluators gate remediation plans before execution and hold risky actions for human approval. |
| Reduced alert fatigue | More alerts do not create better operations unless the system can distinguish noise from action. | The detector classifies operational conditions before planning a response. |
| Better capacity decisions | CPU, memory, database waits, and application latency are business signals when correlated correctly. | The workflow connects infrastructure symptoms with application and database evidence. |
| Continuous operational learning | Incidents should improve future detection, runbooks, and policy. | The final report feeds incident management, problem management, and knowledge feedback. |

The framework positions OCI Observability and Management services as the data and workflow foundation for AI-assisted operations. Agents reason over the evidence, evaluators enforce policy, and human experts stay in control of high-risk or business-impacting change.

## Demo Storyline

This repository is a focused demo scaffold for an OCI AIOps control plane. It is based on two public anchors:

- [OCI AI Ops framework for Cloud Operation Autonomous Resilience](https://royce-fu.com/blog/oci-ai-ops-framework-for-cloud-operation-autonomous-resilience/)
- [adibirzu/octo-observability-demo](https://github.com/adibirzu/octo-observability-demo), an end-to-end OCI observability reference platform

The demo does not clone the full OCTO platform. It adds the AIOps decision layer that can sit beside an instrumented workload and act on telemetry from OCI Monitoring, Events, Streaming, APM, Log Analytics, Database Management, Operations Insights, and related systems.

## Implementation Status

This repository combines an executable local safety demo with a target OCI
reference architecture. It is not a production autonomous remediation system.

| Capability | Executable in this repository | OCI reference status |
| --- | --- | --- |
| OCI alarm and Database Service event normalization | Structural normalization and shared credential/content redaction are executable and covered by adversarial fixtures | Production provenance and service-authentication adapters are not implemented |
| Ingress trust and freshness | Exact local trust scope, explicit fixture provenance, payload limits, and injected trusted-clock freshness checks are executable | The local fixture authority is not a production identity provider |
| Required Database and Compute signal classification and plans | Yes, deterministic demo logic with structured event, metric, and wait dimensions | Live evidence collectors are not implemented |
| Policy evaluation and executor controls | Exact typed listener/archiver plans, action-specific preconditions, immutable digests, signed authorization, and a default-deny one-time execution gate are executable locally | The executor remains simulation-only; no OCI mutation adapter is enabled |
| PRD03-to-PRD04 listener planning | An attested, ledger-committed listener diagnosis is scope/policy/listener/service checked and atomically converted into one immutable plan plus an attested `PENDING_APPROVAL` decision; stable retries preserve the original window, expiry requires re-evaluation, and snapshot restoration requires a local purpose-bound HMAC envelope | Planning-only: raw snapshots are inspection-only; the local HMAC adapter has no durable anti-rollback or managed-key identity, and no grant, approval, execution, verification, network, file, Terraform, or OCI side effect is reachable |
| Human approval contract | The local HMAC verifier re-verifies the raw signed grant at execution, enforces exact detached request bindings, approver/key allowlists and expiry, then atomically consumes the grant nonce and a nonce-independent execution marker | Managed signing, authenticated approver identity, and a production durable replay adapter remain target-only |
| Replay and poison-record behavior | Scoped idempotency, conditional leases, fencing tokens, reconstructed-store replay, compact persistence, and per-record rejection are executable through an injected backend port | The included backend is explicitly local-only; OCI Queue/ADB/DLQ runtime adapters are not implemented |
| Post-action verification | Canonical profiles for compute scaling, listener restart, and archiver remediation enforce exact scope, independent sources/actors, post-action ordering, trusted-clock freshness, and a shared 300-second observation window | The providers are deterministic fixtures; live Monitoring/APM/DBM/Log Analytics adapters are target-only |
| Predictive reliability and problem composition | A local purpose-authenticated, ledger-committed forecast-to-problem pipeline correlates a fresh coherent forecast, a policy-bound independent corroborating source (Database Management history in the tested fixture), and two distinct closed incidents; it supports CPU, storage, memory, I/O, Exadata IOPS, and Exadata throughput, creates one immutable candidate `ProblemRecord`, and preserves governed lifecycle progress on replay | Live Ops Insights/DBM adapters, managed identities and signing, durable cross-process ledgers/outbox/repository, SQL Insights, actionable insights, AWR Hub, and ADDM Spotlight remain target-only |
| Durable control plane | Terraform declarations attach to an existing ADB and provide a fail-closed reference skeleton; a versioned SQL migration defines the target control-state schema | ADB, Queue, Object Storage, Log Analytics projection, retries, and watchdog require separately authorized deployment plus authenticated runtime adapters |
| Live remediation | No; `dry_run=False` changes only the simulated status label and does not call an OCI mutation API | Disabled until IAM separation, typed adapters, rollback, authenticated approval, durable replay protection, redaction, and telemetry verification are proven |
| Twelve-function decomposition | Logical catalog and local combined handler only | Terraform intentionally deploys no Function or Connector |
| Quality and security gates | Local tests, branch coverage, packaging, distribution, dependency audit, static analysis, secret scan, and Terraform validation are described by a monorepo-aware workflow template | The template is not active until installed at the `RFNote_Global` repository root with action references pinned to verified commit SHAs |

These limitations are live-enablement blockers. Passing the local test suite
does not establish conformance with the production contracts in the
[database-first PRD program](docs/prds/README.md).
The [PRD00–PRD05 implementation audit](docs/IMPLEMENTATION-AUDIT.md) maps each
local executable slice to its tests and lists the remaining partial and
target-only requirement areas.

The Terraform boundary is intentionally fail-closed: live Function deployment
is blocked until the design supplies separate identities, restricted egress,
and authenticated durable adapters for each production responsibility.

```mermaid
flowchart LR
    A["OCI telemetry<br/>metrics, logs, events, traces, SQL"] --> B["OCI Monitoring<br/>alarms and events"]
    B --> C["OCI Streaming or Events<br/>event pipeline"]
    C --> D["OCI Functions<br/>AIOps agent entrypoint"]
    D --> E["Collect<br/>correlate evidence"]
    E --> F["Detect<br/>classify condition"]
    F --> G["Plan<br/>propose remediation"]
    G --> H["Evaluate<br/>policy and risk"]
    H --> I{"Approved?"}
    I -- "human approval required" --> J["Slack, email, webhook<br/>approval path"]
    I -- "approved" --> K["Execute<br/>dry-run or controlled action"]
    J --> K
    K --> L["Verify<br/>post-action telemetry"]
    L --> M["Incident and RCA<br/>problem feedback"]
    M --> E
```

The local workflow is dry-run by default. Medium-risk and high-risk plans stop at the approval gate. Read-only diagnostics can be auto-approved by the demo policy.

## What This Demo Shows

The demo follows the operating phases from the OCI AIOps architecture:

| Phase | Purpose | Demo components |
| --- | --- | --- |
| 1. Observability foundation | Collect metrics, logs, events, traces, SQL data, and resource context. | `EvidenceCollector`, sample OCI alarm payloads, simulated evidence. |
| 2. Detection and triggering | Route operational signals into an agent workflow. | OCI Monitoring alarm shape, OCI Events/Streaming path, Functions handler. |
| 3. Autonomous agent loop | Detect, plan, evaluate, approve when required, execute, and verify. | `Detector`, `Planner`, `Evaluator`, default-deny `Executor`, telemetry-provider `Verifier`, `Orchestrator`. |
| 4. Incident and problem management | Produce incident summary, RCA, and feedback for future operations. | `Reporter`, RCA-style workflow output. |

## Quick Start

Run the local dry-run workflow without OCI access:

```bash
cd oci-aiops-framework-demo
make test
make simulate
make simulate-db
make simulate-signal SAMPLE=samples/alarms/database_archiver_hang.json
```

Expected results:

- The sample compute alarm is classified as `compute_saturation`, produces a `scale_compute_pool` plan, and stops at the human approval gate.
- The sample database alarm produces read-only diagnostics and an RCA-style report, but remains unresolved because dry-run output is not recovery evidence.
- `simulate-signal` can exercise every Database and Compute example in `samples/alarms/`.

## Reference Architecture

The intended OCI service flow is:

```text
OCI Monitoring / Events / Log Analytics / APM / DBM / OPSI signals
  -> OCI Events / Connector Hub / API Gateway partner ingress
  -> OCI Streaming bounded-retention transport and replay stream
  -> Connector Hub -> OCI Functions -> OCI Queue commands
  -> Collector / Detector / Planner / Evaluator / Approval / Executor / Verifier
  -> Oracle ADB transactional state/outbox + Object Storage immutable evidence
  -> Log Analytics searchable operational/audit projection
  -> Notifications / Slack / Email / Incident record
  -> RCA and problem-management feedback
```

The architecture emphasizes five design principles:

| Principle | Design implication |
| --- | --- |
| Observability first | Agents need reliable evidence from infrastructure, application, database, security, and SQL signals before they can make useful decisions. |
| Event-driven control plane | Alarms and events should route machine-readable payloads into OCI Streaming, OCI Events, or OCI Functions, not only into human notification channels. |
| Evaluated autonomy | Every proposed action should pass through policy, risk, confidence, and blast-radius checks before execution. |
| Human-in-the-loop governance | Slack, email, webhook approval, and incident workflows are first-class control points for production operations. |
| Resilient by design | At-least-once delivery, Queue retries and DLQ, idempotency, durable checkpoints, dependency circuit breakers, and control-plane monitoring prevent the automation layer from becoming a new single point of failure. |

Detailed design references:

- [Editable codebase component map (Excalidraw)](docs/diagrams/aiops-codebase-components.excalidraw)
- [Rendered codebase component map (SVG)](docs/diagrams/aiops-codebase-components.svg)
- [Rendered codebase component map (PNG)](docs/diagrams/aiops-codebase-components.png)
- [CI installation boundary and workflow template](docs/ci/README.md)
- [Database-first OCI AIOps PRD program](docs/prds/README.md)
- [Architecture and resilience decisions](docs/ARCHITECTURE.md)
- [ADB-centered persistence decision](docs/adr/0001-adb-centered-persistence.md)
- [OCI Functions catalog](docs/FUNCTION-CATALOG.md)
- [Database and Compute signal catalog](docs/SIGNAL-CATALOG.md)

## Repository Layout

```text
oci-aiops-framework-demo/
|-- src/oci_aiops_demo/          Python agent-loop package
|-- functions/aiops-agent/       OCI Functions handler wrapper
|-- infra/terraform/             OCI reference infrastructure
|-- samples/alarms/              Sample OCI alarm payloads
|-- docs/                        Architecture, function/signal catalogs, runbook
|-- tests/                       Local unit tests
|-- env.template                 Demo environment template
|-- Makefile                     Local workflow targets
`-- pyproject.toml
```

## Technical Implementation

The codebase models the agent loop as small, testable components:

| Component | Responsibility |
| --- | --- |
| `EvidenceCollector` | Normalizes the alarm payload and gathers related operational evidence. |
| `Detector` | Classifies the operational condition, such as compute saturation or database response-time degradation. |
| `Planner` | Generates a remediation plan with actions, expected outcome, risk, and approval requirements. |
| `Evaluator` | Checks plan confidence, policy, risk, blast radius, and whether human approval is needed. |
| `Executor` | Records a simulated action result; no live OCI mutation adapter is implemented. |
| `Verifier` | Enforces canonical, scope-bound, independently sourced 300-second evidence profiles for compute scaling, listener restart, and archiver remediation; all providers remain local fixtures. |
| `Reporter` | Produces the incident summary, RCA hypothesis, and problem-management recommendation. |
| `Orchestrator` | Coordinates the full workflow from alarm payload to report. |

## OCI Deployment Path

The Terraform reference stack under `infra/terraform/` declares a control-plane
resource skeleton for an explicitly authorized future apply:

- OCI Streaming stream pool and stream
- OCI Queue with retry visibility and dead-letter handling
- Existing Oracle Autonomous Database attachment by OCID for authoritative
  workflow state, idempotency, leases, approvals, lifecycle records, and the
  transactional outbox
- Versioned ADB SQL migration for the control-state schema; Terraform does not
  create the database or handle database administrator credentials
- Versioned, private Object Storage bucket for evidence artifacts
- Post-commit Log Analytics operational and audit projection (runtime adapter
  remains target-only)
- OCI Notifications topic
- OCI Monitoring sample alarm
- OCI Events rule for critical and recovery Database Service events

It deliberately creates no OCI Functions application, Function, Connector Hub
route, dynamic group, or IAM policy. That deployment remains blocked pending
separate identities, restricted egress, and authenticated durable adapters.
The state split is deliberate: ADB is the sole transactional authority; Object
Storage holds immutable evidence bytes and ADB stores their digests and
locators; Log Analytics receives searchable, redacted post-commit events. Queue
and Streaming transport work but never decide current workflow state.
The handler can still be packaged and tested locally for inspection:

```bash
make function-package
make function-smoke
```

The handler accepts either one OCI alarm/event object or the JSON-list batch
shape used by a Connector Hub Streaming source. Streaming record values are
decoded from base64, responses omit raw payloads, and shared redaction is
applied. This remains a local inspection path, not a deployable production
identity or network boundary. The repository intentionally contains no
`func.yaml`: deployment remains blocked until the Python dependency closure is
hash-locked for the selected Linux architecture and the Fn build/run image
manifests are pinned to verified digests.

## Safety and Governance

This demo is intentionally conservative:

- `OCI_AI_OPS_DRY_RUN=true` by default.
- Evaluator decisions are explicit: `REJECTED`, `PENDING_APPROVAL`, or `APPROVED`.
- Evaluator and executor action types use independent default-deny allowlists.
- Mutating actions such as compute scaling, restarts, and security containment require human approval.
- Approval grants are signed, expiring, bound to the evaluated plan and target resource, re-verified as raw envelopes at the execution gate, and consumed with a nonce-independent execution marker. Authenticated DBA authority and a production cross-instance replay adapter are not implemented.
- Approval resume reconstructs the governed plan from a bounded checkpoint and validates the gate's trust configuration before extending a lease or consuming the grant. The included conditional backend is local-only; it is not an OCI durability claim.
- Delivery and workflow replay use scoped keys, conditional leases, monotonic fencing generations, compact JSON reconstruction, and bounded retention through `ScopedWorkflowStore`. OCI Queue/ADB/DLQ adapters remain target-only.
- Incident timeline reads are detached snapshots, and verified closure requires a one-time capability from an injected local verifier authorizer. The authenticated delivery and closure-verifier adapters are not production identities.
- The local `ProblemRecord` repository port enforces compare-and-append history, exact lifecycle capabilities, bounded records, and verified mitigation evidence. Concrete backends exist only as local test fixtures; no production problem repository is included.
- The local predictive-reliability pipeline authenticates and commits forecast, corroboration, and recurrence evidence independently, rejects stale or contradictory forecasts, and creates only a non-incident candidate record. It exposes no plan, grant, approval, action, or execution API.
- Database response-time incidents collect diagnostics instead of changing database state.
- The executor records the simulated action log that would be attached to an incident; it does not perform the action.
- The evaluator makes approval decisions explicit so the operator can see why a plan was allowed, blocked, or held.

This matches the framework design principle: autonomous resilience requires evaluators, policy gates, and human-in-the-loop controls.

## Integration Roadmap

1. Replace the deterministic `EvidenceCollector` with live OCI clients for Monitoring, APM, Logging Analytics, Database Management, Operations Insights, and Resource Analytics.
2. Implement ADB transactional checkpoints and outbox publication, Queue command transitions, content-addressed Object Storage evidence persistence, redacted Log Analytics projections, DLQ publication, and restart/resume tests.
3. Deploy the tested approval contract through API Gateway or OIC, with Vault-backed signing and conditional nonce consumption.
4. Add a live executor for one bounded low-risk action only after separate IAM identities, rollback, and telemetry verification are proven.
5. Add OpenTelemetry or OCI APM export around each phase of the agent loop.
6. Add third-party observability and security integrations through OCI Streaming or API-based ingestion for tools such as Datadog, Dynatrace, New Relic, SIEM, and SOAR platforms.

## Source Alignment

- Business and architecture narrative: [OCI AI Ops framework for Cloud Operation Autonomous Resilience](https://royce-fu.com/blog/oci-ai-ops-framework-for-cloud-operation-autonomous-resilience/)
- Observability workload reference: [adibirzu/octo-observability-demo](https://github.com/adibirzu/octo-observability-demo)
