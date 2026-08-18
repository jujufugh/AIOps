-- V001: authoritative AIOps workflow control state for an existing ADB schema.
--
-- Run this migration as the separately governed application schema identified
-- by Terraform's workflow_schema_name output. It deliberately creates no
-- database, schema owner, credential, network rule, or privilege grant.
-- Object Storage holds immutable evidence payloads; these tables hold control
-- state and evidence manifests. Log Analytics receives only a derived,
-- redacted, post-commit searchable projection through the outbox.
-- Expired rows are removed by a separately approved retention job; Oracle TTL
-- semantics are not assumed.

create table aiops_workflow_checkpoint (
    workflow_key              varchar2(512 char) not null,
    tenancy_id                varchar2(255 char) not null,
    compartment_id            varchar2(255 char) not null,
    producer                  varchar2(255 char) not null,
    resource_id               varchar2(512 char) not null,
    event_id                  varchar2(512 char) not null,
    -- Supplied by state.derive_scope_digest from the exact canonical trusted
    -- scope tuple; readable scope fields remain non-indexed audit attributes.
    scope_digest              char(64 byte) not null,
    incident_id               varchar2(255 char) not null,
    idempotency_key           varchar2(512 char) not null,
    workflow_status           varchar2(32 char) not null,
    workflow_state_json       clob not null,
    state_version             number(19, 0) default 0 not null,
    execution_generation      number(19, 0) default 0 not null,
    fencing_token             number(19, 0) default 0 not null,
    lease_owner_id            varchar2(255 char),
    lease_expires_on          timestamp(6) with time zone,
    checkpoint_expires_on     timestamp(6) with time zone not null,
    policy_version            varchar2(128 char),
    payload_ref               varchar2(1024 char),
    created_on                timestamp(6) with time zone default systimestamp not null,
    updated_on                timestamp(6) with time zone default systimestamp not null,
    constraint workflow_checkpoint_pk primary key (workflow_key),
    constraint workflow_scope_digest_ck check (
        regexp_like(scope_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint workflow_scope_digest_uq unique (scope_digest),
    constraint workflow_idempotency_uq unique (idempotency_key),
    constraint workflow_state_json_ck check (workflow_state_json is json),
    -- PENDING_APPROVAL is the canonical persisted approval-wait state used by
    -- the executable workflow and governed-remediation contracts.
    constraint workflow_status_ck check (
        workflow_status in (
            'RECEIVED',
            'ENRICHING',
            'DETECTED',
            'PLANNED',
            'EVALUATED',
            'PENDING_APPROVAL',
            'APPROVED',
            'EXECUTING',
            'VERIFYING',
            'RESOLVED',
            'REJECTED',
            'ESCALATED',
            'FAILED',
            'DEAD_LETTERED'
        )
    ),
    constraint workflow_policy_version_ck check (
        workflow_status not in (
            'EVALUATED',
            'PENDING_APPROVAL',
            'APPROVED',
            'EXECUTING',
            'VERIFYING',
            'RESOLVED',
            'REJECTED'
        )
        or policy_version is not null
    ),
    constraint workflow_versions_ck check (
        state_version >= 0
        and execution_generation >= 0
        and fencing_token >= 0
    ),
    constraint workflow_lease_ck check (
        (lease_owner_id is null and lease_expires_on is null)
        or (lease_owner_id is not null and lease_expires_on is not null)
    ),
    constraint workflow_expiry_ck check (checkpoint_expires_on > created_on),
    constraint workflow_updated_ck check (updated_on >= created_on)
);

create index workflow_expiry_ix
    on aiops_workflow_checkpoint (checkpoint_expires_on, workflow_status);

create index workflow_incident_ix
    on aiops_workflow_checkpoint (incident_id, updated_on);

-- Append-only domain records are versioned by (record_id, record_version).
-- UPDATE and DELETE privileges remain outside this migration and should not be
-- granted to the application writer role.
create table aiops_control_record_version (
    record_id                 varchar2(255 char) not null,
    record_version            number(19, 0) not null,
    record_kind               varchar2(24 char) not null,
    workflow_key              varchar2(512 char),
    parent_record_id          varchar2(255 char),
    record_status             varchar2(32 char) not null,
    record_json               clob not null,
    record_digest             varchar2(64 char) not null,
    recorded_by               varchar2(255 char) not null,
    recorded_on               timestamp(6) with time zone default systimestamp not null,
    retention_expires_on      timestamp(6) with time zone not null,
    constraint control_record_version_pk primary key (record_id, record_version),
    constraint control_record_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint control_record_kind_ck check (
        record_kind in (
            'INCIDENT',
            'DIAGNOSIS',
            'PLAN',
            'POLICY',
            'DECISION',
            'APPROVAL',
            'ACTION',
            'VERIFICATION',
            'REPORT'
        )
    ),
    constraint control_record_workflow_ck check (
        workflow_key is not null or record_kind = 'POLICY'
    ),
    constraint control_record_version_ck check (record_version > 0),
    constraint control_record_json_ck check (record_json is json),
    constraint control_record_hash_ck check (
        regexp_like(record_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint control_record_expiry_ck check (retention_expires_on > recorded_on)
);

create index control_record_workflow_ix
    on aiops_control_record_version (workflow_key, record_kind, recorded_on);

create table aiops_idempotency_record (
    idempotency_key           varchar2(512 char) not null,
    workflow_key              varchar2(512 char) not null,
    request_digest            varchar2(64 char) not null,
    result_digest             varchar2(64 char),
    disposition               varchar2(24 char) not null,
    created_on                timestamp(6) with time zone default systimestamp not null,
    expires_on                timestamp(6) with time zone not null,
    constraint idempotency_record_pk primary key (idempotency_key),
    constraint idempotency_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint idempotency_request_hash_ck check (
        regexp_like(request_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint idempotency_result_hash_ck check (
        result_digest is null
        or regexp_like(result_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint idempotency_disposition_ck check (
        disposition in ('RESERVED', 'COMPLETED', 'FAILED', 'REJECTED')
    ),
    constraint idempotency_expiry_ck check (expires_on > created_on)
);

create index idempotency_workflow_expiry_ix
    on aiops_idempotency_record (workflow_key, expires_on);

create table aiops_replay_marker (
    marker_key                varchar2(512 char) not null,
    replay_group_id           varchar2(255 char) not null,
    workflow_key              varchar2(512 char),
    marker_kind               varchar2(24 char) not null,
    binding_digest            varchar2(64 char) not null,
    consumed_by               varchar2(255 char) not null,
    consumed_on               timestamp(6) with time zone default systimestamp not null,
    expires_on                timestamp(6) with time zone not null,
    constraint replay_marker_pk primary key (marker_key),
    constraint replay_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint replay_kind_ck check (
        marker_kind in ('NONCE', 'EXECUTION', 'AUTHORIZATION')
    ),
    constraint replay_binding_hash_ck check (
        regexp_like(binding_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint replay_expiry_ck check (expires_on > consumed_on)
);

create index replay_group_ix
    on aiops_replay_marker (replay_group_id, marker_kind);

create index replay_expiry_ix
    on aiops_replay_marker (expires_on);

create table aiops_problem_record_version (
    problem_id                varchar2(255 char) not null,
    record_version            number(19, 0) not null,
    workflow_key              varchar2(512 char) not null,
    problem_status            varchar2(24 char) not null,
    record_json               clob not null,
    record_digest             varchar2(64 char) not null,
    recorded_by               varchar2(255 char) not null,
    recorded_on               timestamp(6) with time zone default systimestamp not null,
    retention_expires_on      timestamp(6) with time zone not null,
    constraint problem_record_version_pk primary key (problem_id, record_version),
    constraint problem_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint problem_version_ck check (record_version > 0),
    constraint problem_status_ck check (
        problem_status in ('OPEN', 'ACKNOWLEDGED', 'MITIGATED', 'RESOLVED', 'CLOSED')
    ),
    constraint problem_json_ck check (record_json is json),
    constraint problem_hash_ck check (
        regexp_like(record_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint problem_expiry_ck check (retention_expires_on > recorded_on)
);

create index problem_workflow_ix
    on aiops_problem_record_version (workflow_key, recorded_on);

create table aiops_evidence_manifest (
    evidence_digest           varchar2(64 char) not null,
    workflow_key              varchar2(512 char) not null,
    evidence_ref              varchar2(1024 char) not null,
    object_namespace          varchar2(255 char) not null,
    bucket_name               varchar2(255 char) not null,
    object_name               varchar2(1024 byte) not null,
    object_version_id         varchar2(255 char) not null,
    object_etag               varchar2(255 char) not null,
    content_type              varchar2(255 char) not null,
    content_length_bytes      number(19, 0) not null,
    kms_key_id                varchar2(512 char),
    source_system             varchar2(255 char) not null,
    source_reference          varchar2(1024 char),
    legal_hold_flag           char(1 char) default 'N' not null,
    created_on                timestamp(6) with time zone default systimestamp not null,
    retention_expires_on      timestamp(6) with time zone not null,
    constraint evidence_manifest_pk primary key (evidence_digest),
    constraint evidence_reference_uq unique (evidence_ref),
    constraint evidence_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint evidence_hash_ck check (
        regexp_like(evidence_digest, '^[0-9a-f]{64}$', 'c')
    ),
    constraint evidence_reference_ck check (
        evidence_ref = 'object://evidence/sha256:' || evidence_digest
    ),
    constraint evidence_length_ck check (content_length_bytes >= 0),
    constraint evidence_legal_hold_ck check (legal_hold_flag in ('Y', 'N')),
    constraint evidence_expiry_ck check (retention_expires_on > created_on)
);

create index evidence_workflow_ix
    on aiops_evidence_manifest (workflow_key, created_on);

create index evidence_expiry_ix
    on aiops_evidence_manifest (retention_expires_on, legal_hold_flag);

create table aiops_transactional_outbox (
    outbox_id                 varchar2(64 char) not null,
    event_key                 varchar2(512 char) not null,
    workflow_key              varchar2(512 char) not null,
    destination_kind          varchar2(24 char) not null,
    destination_ref           varchar2(512 char) not null,
    aggregate_type            varchar2(128 char) not null,
    aggregate_id              varchar2(512 char) not null,
    event_type                varchar2(255 char) not null,
    -- Redacted structured event or command only; never evidence bytes.
    payload_json              clob not null,
    outbox_status             varchar2(24 char) default 'PENDING' not null,
    attempt_count             number(10, 0) default 0 not null,
    available_on              timestamp(6) with time zone default systimestamp not null,
    lease_owner_id            varchar2(255 char),
    lease_expires_on          timestamp(6) with time zone,
    published_on              timestamp(6) with time zone,
    last_error_code           varchar2(128 char),
    version_number            number(19, 0) default 0 not null,
    created_on                timestamp(6) with time zone default systimestamp not null,
    updated_on                timestamp(6) with time zone default systimestamp not null,
    expires_on                timestamp(6) with time zone not null,
    constraint transactional_outbox_pk primary key (outbox_id),
    constraint outbox_destination_uq unique (
        event_key,
        destination_kind,
        destination_ref
    ),
    constraint outbox_workflow_fk foreign key (workflow_key)
        references aiops_workflow_checkpoint (workflow_key),
    constraint outbox_payload_json_ck check (payload_json is json),
    constraint outbox_status_ck check (
        outbox_status in ('PENDING', 'IN_FLIGHT', 'PUBLISHED', 'FAILED', 'DEAD')
    ),
    constraint outbox_destination_ck check (
        destination_kind in (
            'QUEUE',
            'STREAMING',
            'LOG_ANALYTICS',
            'NOTIFICATION'
        )
    ),
    constraint outbox_counts_ck check (attempt_count >= 0 and version_number >= 0),
    constraint outbox_lease_ck check (
        (lease_owner_id is null and lease_expires_on is null)
        or (lease_owner_id is not null and lease_expires_on is not null)
    ),
    constraint outbox_inflight_ck check (
        outbox_status <> 'IN_FLIGHT'
        or (lease_owner_id is not null and lease_expires_on is not null)
    ),
    constraint outbox_published_ck check (
        outbox_status <> 'PUBLISHED' or published_on is not null
    ),
    constraint outbox_updated_ck check (updated_on >= created_on),
    constraint outbox_expiry_ck check (expires_on > created_on)
);

create index outbox_dispatch_ix
    on aiops_transactional_outbox (
        outbox_status,
        available_on,
        lease_expires_on
    );

create index outbox_expiry_ix
    on aiops_transactional_outbox (expires_on);
