# OCI Functions Catalog

This catalog decomposes the OCI AIOps control plane into functions with narrow
responsibilities and IAM boundaries. Deployments can combine low-volume
functions, but the logical contracts and identities remain separate.

> **Implementation boundary:** This is a logical production catalog. The
> repository provides one combined local dry-run `aiops-agent` handler for
> inspection, but the checked-in Terraform deploys no Function. It does not
> currently deploy these twelve identities or grant workload mutation
> permissions.

## Runtime topology

```text
Events / Monitoring / Logging / partners
  -> Streaming -> Connector Hub -> event-normalizer
  -> Queue -> evidence-correlator -> signal-classifier
  -> Queue -> remediation-planner -> policy-evaluator
  -> approval-handler when required
  -> compute-action-executor or database-action-executor
  -> verification-reconciler -> incident-rca-publisher

control-plane-watchdog observes every stage
```

## Function inventory

| Function | Trigger and inputs | OCI services connected | Output | IAM and autonomy boundary |
| --- | --- | --- | --- | --- |
| `event-normalizer` | Connector Hub batch from Streaming; API Gateway event | Events, Monitoring payloads, Streaming, Queue, ADB, Object Storage | Canonical signal envelope and ingest checkpoint | Can persist ingress identity and publish work only; cannot read unrelated evidence or mutate resources. |
| `evidence-correlator` | `ENRICH` queue command | Monitoring, Logging Search, Logging Analytics, APM, Database Management, Operations Insights, Resource Search, Object Storage, ADB | Evidence manifest with correlation confidence | Read-only observability permissions; stores immutable bytes in Object Storage and their manifest in ADB, with no workload mutation permission. |
| `signal-classifier` | Evidence manifest | ADB, Object Storage, optionally OCI Generative AI | Typed detection, severity, confidence, and rationale | Classification only; model output is treated as untrusted candidate data. |
| `remediation-planner` | Detection plus evidence references | OCI Generative AI, Object Storage runbooks, ADB policy context | Versioned plan with expected outcome and blast radius | Cannot approve or execute its own plan. Tool and action names come from an allowlist. |
| `policy-evaluator` | Versioned plan and resource context | ADB policy store, Resource Search, IAM metadata, Audit | Approve, reject, or require-human decision | Has no workload mutation permission. Decision binds the exact plan digest, policy, scope, and expiry. |
| `approval-handler` | API Gateway callback or OIC workflow response | API Gateway, Notifications, OIC, Vault, ADB, Queue | Authenticated single-use approval or rejection command | Validates identity, signature, plan digest, expiry, and ADB-backed replay state; cannot execute actions. |
| `compute-action-executor` | Approved `EXECUTE_COMPUTE` command | Compute, Autoscaling, Resource Manager, Monitoring, Audit, ADB | Action receipt and verification command | Separate dynamic group; allowlisted resources and bounded scale/restart operations only. |
| `database-action-executor` | Approved `EXECUTE_DATABASE` command | Database Management, Base Database Service APIs, Exadata Database Service on Dedicated Infrastructure APIs, reviewed target-specific typed guest-operation adapter, Object Storage, Audit, ADB | Diagnostic or action receipt and verification command | Separate dynamic group; read-only diagnostics by default. Each target adapter has an exact input schema, resource allowlist, timeout, attempt limit, and compensation contract. ExaCLI is read-only evidence only; generic SQL and shell are prohibited. Unsupported ExaDB-D or Base Database actions are escalation-only. |
| `verification-reconciler` | Verification command after stabilization delay | Monitoring, Logging Analytics, APM, Database Management, Operations Insights, ADB | Resolved, retry, rollback, or escalation decision | Read-only workload access plus conditional ADB state writes. It cannot declare success without observed evidence. |
| `incident-rca-publisher` | Terminal or escalation state | ADB, Object Storage, Log Analytics, Notifications, OIC, Streaming | Incident timeline, RCA artifact, problem record, searchable audit event, partner status event | Publishes records and notifications only; sensitive evidence is referenced, not copied into messages. |
| `feedback-policy-curator` | Closed incident and recurrence batch | ADB, Object Storage, OCI Generative AI | Proposed detector, runbook, or policy revision | Proposals require review; it cannot promote policy or code automatically. |
| `control-plane-watchdog` | Scheduled invocation and Monitoring alarms | Monitoring, Logging, Log Analytics, Functions, Connector Hub, Queue, Streaming, ADB, Notifications | Framework-health metrics and operator incident | Uses an independent notification path and has no workload mutation permission. |

## Common processing contract

Every function follows the same processing sequence:

1. Validate schema, size, source, resource scope, and required identifiers.
2. Load the idempotency record and expected workflow state.
3. Return the existing result when the step already completed.
4. Acquire a conditional lease with a bounded expiry.
5. Perform one logical step with bounded retries and timeouts.
6. Store immutable evidence bytes in Object Storage, then commit the result,
   evidence reference, and outbox row atomically in ADB before publishing the
   next command or Log Analytics projection.
7. Release the lease or allow it to expire safely after failure.
8. Emit structured logs, metrics, and trace context without secrets or raw
   diagnostic bundles.

## Queue channels

| Channel | Producer | Consumer | Failure path |
| --- | --- | --- | --- |
| `ingest` | `event-normalizer` | `evidence-correlator` | Ingest DLQ and operator notification |
| `decision` | Correlator and classifier | Planner and evaluator | Decision DLQ; incident remains open |
| `approval` | Evaluator and API callback | `approval-handler` | Expire plan and require re-evaluation |
| `execution-compute` | Evaluator or approval handler | `compute-action-executor` | Stop retries before action ambiguity; reconcile actual state |
| `execution-database` | Evaluator or approval handler | `database-action-executor` | Escalate uncertain partial action to DBA |
| `verification` | Executors | `verification-reconciler` | Incident remains unresolved |
| `publication` | Verifier | `incident-rca-publisher` | Retry publication without re-executing remediation |

## Idempotency keys

- Ingress: provider event ID when available; otherwise a digest of source,
  resource OCID, signal identity, state, and bounded time window.
- OCI Monitoring delivery: `dedupeKey` plus message `timestamp`; `dedupeKey`
  alone is reserved for stable incident correlation.
- Plan: incident ID, evidence version, planner version, and runbook version.
- Approval: incident ID, plan digest, approver identity, and nonce.
- Execution: incident ID, plan digest, action ID, resource OCID, and attempt
  generation.
- Publication: incident ID, report type, and report version.

Idempotency prevents duplicate side effects. It does not suppress a recurring
incident after the prior incident has closed; recurrence policy controls that
separately.

## Function observability

Each invocation emits:

- `incidentId`, `correlationId`, `function`, `step`, and `attempt`
- duration, outcome, retry class, and dependency latency
- queue age and workflow-state age
- policy and runbook versions
- action ID and resource digest for executor calls
- trace context propagated from the originating workload when available

Raw alert logs, SQL text, diagnostic packages, approval credentials, and
secrets are stored as immutable Object Storage evidence when retention is
authorized and are excluded from normal logs, Log Analytics projections, and
notifications. ADB stores only their controlled references and digests.

The combined local Function keeps only a compact redacted replay result with
a 15-minute TTL, 128-entry cap, and 4 MB cumulative limit. It atomically
reserves each delivery key so concurrent duplicates fail retryably instead of
both processing. This cache is not a substitute for transactional ADB state.
