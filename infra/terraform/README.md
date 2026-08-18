# Terraform reference stack

This stack creates the OCI-side control-plane skeleton for the AIOps demo:

- OCI Streaming stream pool and 72-hour bounded-retention transport/replay
  stream
- OCI Queue with visibility timeout, retries, and dead-letter handling
- attachment to an existing, separately governed Autonomous Database for
  authoritative workflow control state
- Private, versioned Object Storage evidence bucket
- OCI Notifications topic with no external subscriptions
- OCI Monitoring sample alarm for Compute CPU pressure, delivered to both Streaming and Notifications
- OCI Events rule for critical and recovery Database Service events

The Terraform is intentionally conservative. It looks up the approved ADB by
OCID but does not create or change an ADB, schema owner, database credential,
wallet, network path, backup policy, or privilege grant. It also does not create
Functions, Connector Hub routes, IAM policies, dynamic groups, or email/webhook
subscriptions. The topic is an internal control-plane endpoint only; external
notification egress must be provisioned separately after recipient policy,
redaction, and data-minimization review. Use a dedicated compartment for demo
work.

The resources are a schema skeleton for durable boundaries. The checked-in
Python code has only local test adapters and performs no live OCI remediation.
A production design must use separate identities, restricted egress, and
authenticated durable adapters before adding any Function or executor.

## Minimal flow

```bash
terraform init
terraform apply \
  -var region=us-ashburn-1 \
  -var compartment_id=ocid1.compartment.oc1..example \
  -var workflow_adb_id=ocid1.autonomousdatabase.oc1.iad.example
```

Override `evidence_bucket_name` if the default bucket name already exists in
the tenancy namespace. `workflow_schema_name` defaults to `AIOPS_CONTROL` and
must identify the existing application schema where the database team's
authorized migration process applies
[`../adb/migrations/V001__aiops_control_state.sql`](../adb/migrations/V001__aiops_control_state.sql).
Terraform reports the ADB and schema attachment as outputs; it does not connect
to that schema or run SQL.

Set `enable_durable_state=false` only for a disposable demonstration that does
not require Queue, ADB control state, or evidence storage. When disabled, the
stack creates neither the Queue nor evidence bucket and performs no ADB lookup.
Set `evidence_kms_key_id` to use a customer-managed Vault key. Define evidence
retention and legal-hold policy for the deployment before storing production
diagnostic artifacts.

Log Analytics receives only a derived, redacted, post-commit searchable
projection. Do not use it for transactional checkpoints, idempotency, replay
protection, or the outbox. OCI Queue and Streaming remain transport, not the
system of record.

This configuration is not a Function-enabled or production deployment. Do not
add a Function image, Connector Hub route, subscription endpoint, or mutation
policy until those controls have their own reviewed Terraform module.

## Validation

```bash
terraform fmt -check
terraform init -backend=false
terraform validate
```

The checked-in stack is a reference contract. Validate it with the provider
version selected by your deployment pipeline before applying it to OCI. The
provider is pinned; commit the generated `.terraform.lock.hcl` after the first
successful `terraform init` so checksums are reproducible.
