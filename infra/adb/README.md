# Existing ADB control-state schema

This directory contains versioned SQL migrations for the authoritative AIOps
workflow control state. The target is an existing, separately governed
Autonomous Database and application schema. This repository does not create an
ADB, schema owner, database credential, wallet, network path, or privilege
grant.

The service boundaries are deliberate:

- ADB owns workflow checkpoints, append-only control-domain record versions,
  idempotency records, replay markers, problem-record versions, evidence
  manifests, and the transactional outbox.
- Object Storage owns immutable evidence objects. ADB stores only their
  content-addressed manifests and retention metadata.
- OCI Queue and Streaming are bounded-retention transport/replay services, not
  systems of record.
- Log Analytics receives a derived, redacted, post-commit searchable
  projection; it is not a transactional workflow state store.

## Migration contract

`migrations/V001__aiops_control_state.sql` is an ordered, immutable migration.
Apply it while connected as the existing application schema reported by the
Terraform `workflow_schema_name` output. The migration uses unquoted Oracle
identifiers, typed `TIMESTAMP WITH TIME ZONE` columns, relational and JSON
constraints, and explicit `*_expires_on` retention timestamps.

### Authenticated scope identity

The deployment adapter must populate `scope_digest` with
`state.derive_scope_digest(scope)`. That helper UTF-8 encodes the exact trusted
scope tuple `(tenancy_id, compartment_id, producer, resource_id, event_id)`,
prefixes each value with its unsigned four-byte big-endian byte length,
concatenates the five framed values in that order, and returns the lowercase
SHA-256 hex digest. The database enforces the 64-byte lowercase digest format
and uniqueness. `workflow_key` remains the primary key; the readable scope
columns remain non-indexed audit attributes.

`PENDING_APPROVAL` is the sole canonical persisted state for a workflow waiting
on governed approval. `AWAITING_APPROVAL` and workflow-level `COMPLETED` are not
schema vocabulary. `COMPLETED` remains valid only as an idempotency-record
disposition.

The migration intentionally does not include `CREATE USER`, grants, secrets,
wallet material, cleanup jobs, or application adapters. The owning database
team must provide those through its normal governance and migration pipeline.
Record the migration checksum in that pipeline; never edit an applied version.
Add a new `VNNN__description.sql` file for each later schema change.

Replay-related nonce and execution markers sharing a `replay_group_id` must be
inserted in one database transaction. Workflow state changes and their outbox
event must likewise commit in one transaction. Expiry timestamps express the
retention decision, but a separately approved job must perform deletion and
honor `legal_hold_flag` on evidence manifests.

Each transactional-outbox row represents one destination, with independent
status and retry state for Queue, Streaming, Log Analytics, or Notifications.
Its `payload_json` is a redacted structured event or command, never evidence
bytes. The application writer role should have `INSERT` and `SELECT`, but not
`UPDATE` or `DELETE`, on append-only control-record versions; privileges remain
the owning database team's responsibility and are intentionally absent here.
Control records normally bind to one workflow. A `POLICY` version may omit
`workflow_key` so the same authoritative policy can exist before and be
referenced by multiple workflows; no other record kind may omit that key.

## Promotion gate

Before promotion, execute every migration against an isolated target-version
Oracle Database or ADB schema configured with `AL32UTF8` and the deployment's
supported database block size. That gate must exercise the DDL, indexes, JSON
and relational constraints, and expected failure cases. The checked-in regex
and static contract tests are not Oracle DDL execution and cannot replace this
isolated schema test.

Live ADB adapters remain target-only. The checked-in Python code defines local
ports and test doubles; the presence of this schema or a Terraform attachment
does not make the demo production-ready.
