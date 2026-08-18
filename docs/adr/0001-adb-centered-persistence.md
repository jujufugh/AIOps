# ADR 0001: ADB-Centered Persistence

- **Status:** Accepted
- **Date:** 2026-08-18

## Context

The target OCI AIOps control plane needs one transactional authority for mutable
workflow and governance state, durable immutable storage for evidence artifacts,
and a searchable operational and audit view. OCI Functions remain stateless,
while Queue and Streaming use at-least-once delivery and can redeliver work.

The previous reference design assigned mutable control state to OCI NoSQL. The
approved deployment instead uses an existing, separately governed Oracle
Autonomous Database (ADB).

## Decision

Oracle ADB is the sole authoritative store for mutable control-plane state. This
includes incidents, workflow checkpoints and transitions, idempotency and replay
keys, leases and fencing generations, policy and plan versions, approvals and
nonce consumption, execution and verification state, problem-record lifecycle,
and the transactional outbox.

Private, versioned Object Storage holds immutable, content-addressed evidence
bundles, diagnostic packages, receipts, snapshots, and RCA or report artifacts.
ADB stores their digests, references, provenance, and retention metadata; it does
not duplicate their raw bodies.

OCI Log Analytics receives a derived, redacted projection of structured
operational and audit events for search, correlation, alerting, and
investigation. That projection can be rebuilt from authoritative records and is
never used to commit or authorize a workflow transition.

OCI Queue and OCI Streaming are non-authoritative delivery and replay transports.
Each state transition and its outbox record commit atomically in ADB. Publication
to Queue, Streaming, Log Analytics, or other consumers occurs asynchronously from
the outbox and remains safe under duplicate delivery.

The existing ADB is governed and provisioned outside this repository. This
repository must not claim that an ADB runtime adapter, database schema, identity,
network path, or production readiness has been deployed until each is validated.

## Superseded alternative

OCI NoSQL as the mutable workflow-state store is rejected and superseded for
this architecture. Retaining it would create a second control-state authority
and prevent the workflow transition and event outbox from sharing one database
transaction. This decision is specific to this control plane and is not a
general assessment of OCI NoSQL.

## Consequences

- The NoSQL Terraform table, variables, outputs, tests, and documentation must
  be removed or replaced with ADB adapter and schema-migration contracts.
- ADB schema changes require versioned migrations, least-privilege identities,
  connection management, backup and recovery validation, and deployment tests.
- Log Analytics delay or unavailability does not block an ADB state commit;
  outbox publication retries until the derived projection is current.
- Object Storage references must remain content-addressed and integrity-checked,
  with private access, encryption, retention, and lifecycle controls.
- Queue and Streaming retention cannot be treated as authoritative history.
