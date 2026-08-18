# Terraform reference stack

This stack creates the OCI-side control-plane skeleton for the AIOps demo:

- OCI Streaming stream pool and 72-hour event journal
- OCI Queue with visibility timeout, retries, and dead-letter handling
- OCI NoSQL Database workflow-state and idempotency table
- Private, versioned Object Storage evidence bucket
- OCI Notifications topic with no external subscriptions
- OCI Monitoring sample alarm for Compute CPU pressure, delivered to both Streaming and Notifications
- OCI Events rule for critical and recovery Database Service events

The Terraform is intentionally conservative. It does not create Functions,
Connector Hub routes, IAM policies, dynamic groups, or email/webhook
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
  -var compartment_id=ocid1.compartment.oc1..example
```

Override `evidence_bucket_name` if the default bucket name already exists in
the tenancy namespace. Set `enable_durable_state=false` only for a disposable
demonstration that does not require Queue, NoSQL, or evidence storage.
Set `evidence_kms_key_id` to use a customer-managed Vault key. Define evidence
retention and legal-hold policy for the deployment before storing production
diagnostic artifacts.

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
