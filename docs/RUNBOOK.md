# Runbook

## Local dry run

```bash
cd oci-aiops-framework-demo
make test
make simulate
make simulate-db
```

Expected outcome:

- Detection classification: `compute_saturation`
- Plan: `scale_compute_pool`
- Evaluation: human approval required
- Execution: `awaiting_approval`
- RCA-style incident report is generated

## Database diagnostic dry run

```bash
make simulate-db
```

Expected outcome:

- Detection classification: `database_response_time`
- Plan: `collect_database_diagnostics`
- Evaluation: auto-approved read-only diagnostics
- Execution: `dry_run`
- Verification: unresolved because diagnostics and dry-run output are not post-action recovery evidence

## Exercise catalog signals

Use `SAMPLE` to run any payload under `samples/alarms/`:

```bash
make simulate-signal SAMPLE=samples/alarms/database_ora_00600.json
make simulate-signal SAMPLE=samples/alarms/database_listener_down.json
make simulate-signal SAMPLE=samples/alarms/database_enqueue_tx.json
make simulate-signal SAMPLE=samples/alarms/compute_memory_high.json
```

Expected policy behavior:

- ORA-00600/ORA-07445, listener connection, capacity, wait, and I/O signals produce read-only diagnostics.
- Listener down, instance crash, archiver hang, database hang, Compute CPU, and Compute memory remediation plans stop at the approval gate.
- No dry-run workflow reports the incident as resolved.
- CLI output omits the raw payload by default; use `--include-raw` only for local, non-sensitive debugging.

## Package OCI Function

```bash
make function-package
make function-smoke
```

`make function-package` uses an atomic, repository-confined staging helper and
excludes bytecode/cache artifacts. The smoke target exercises that packaged
handler locally. This repository intentionally contains no `func.yaml`; the
checked-in Terraform does not deploy a Function. Before adding a deployment
manifest, select the Function Linux architecture, commit a complete
hash-locked dependency closure, and pin both Fn build and runtime images to
verified registry digests.

## Deploy Terraform control plane

```bash
cd infra/terraform
terraform init
terraform apply \
  -var region=us-ashburn-1 \
  -var compartment_id=ocid1.compartment.oc1..example \
  -var workflow_adb_id=ocid1.autonomousdatabase.oc1..example
```

The reference stack creates Streaming, Queue, a versioned evidence bucket, an
unsubscribed Notifications topic, a dual-destination sample alarm, and the
Database Service Events rule. It attaches to an existing, separately governed
ADB by OCID but does not provision the database, handle administrator
credentials, or apply SQL. Apply the versioned migration under
`infra/adb/migrations/` through the approved database-change pipeline before a
runtime adapter is enabled. It does not create a Function, Connector Hub route,
IAM policy, dynamic group, Log Analytics projection, or external notification
subscription.

Treat `terraform apply` as a separately authorized deployment action. Review
the plan in a dedicated demo compartment first. Function execution and
external notification remain fail-closed until separate identities,
restricted egress, redaction, authenticated durable adapters, and recipient
policy are implemented in their own reviewed modules.

## Production hardening checklist

- Add IAM policies with least privilege for each OCI API call.
- Store all secrets in OCI Vault.
- Emit APM spans around every agent phase.
- Persist all plans, evaluations, approvals, and execution evidence.
- Keep mutable workflow, idempotency, approval, lease/fencing, lifecycle, and
  outbox state authoritative in ADB.
- Keep immutable evidence bytes in Object Storage with their digest and locator
  in ADB; send only redacted post-commit operational/audit events to Log
  Analytics.
- Never treat Queue, Streaming, Object Storage, or Log Analytics as the current
  workflow-state authority.
- Require approval for all production mutating actions until the runbook has a proven track record.
- Add rollback plans for every executor action.
- Alarm on stream lag, queue age/depth, DLQ growth, connector failures, function errors, and stale workflow checkpoints.
- Keep the Notifications path independent from the autonomous workflow.
- Provision external notification subscribers only after recipient-domain,
  redaction, and data-minimization review.
- Test duplicate delivery, poison messages, throttling, approval expiry, partial execution, and uncertain verification.
