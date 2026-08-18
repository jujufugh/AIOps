"""True-RED contract for the local-only PRD03 diagnosis composition boundary.

The production module is intentionally absent while PRD03 is being implemented.
Keeping the import skip at module scope makes this file executable now without
turning the contract into a provisional, caller-controlled API.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from collections.abc import Mapping
from datetime import datetime, timezone
import ast
import hashlib
import inspect
import threading
import unittest
from unittest.mock import patch

from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook
from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile, EvidenceBundle
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_suppression import (
    BoundEvidenceProfile,
    LocalSuppressionAuthorizer,
    SuppressionEvidence,
    VerifiedSuppressionAuthorization,
)
from oci_aiops_demo.incident_timeline import AuthenticatedInvocationScope, IncidentTimeline

try:
    from oci_aiops_demo.incident_diagnosis_pipeline import (  # type: ignore[import-not-found]
        AtomicDiagnosisLedger,
        BoundDiagnosisPlan,
        DiagnosisRequest,
        DiagnosisResult,
        IncidentDiagnosisPipeline,
        DiagnosisReplayConflict,
        DiagnosisBindingError,
        DiagnosisReceipt,
        Hypothesis,
        HumanEscalation,
        SuppressionReceipt,
        SuppressionAttempt,
    )
except ModuleNotFoundError as exc:
    if exc.name != "oci_aiops_demo.incident_diagnosis_pipeline":
        raise
    raise unittest.SkipTest("PRD03 V1b production module is not present (RED contract)") from exc


NOW = datetime(2026, 7, 30, 12, tzinfo=timezone.utc)
REF = "object://evidence/sha256:" + ("a" * 64)


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _profile_document(profile: DatabaseTargetProfile) -> dict[str, object]:
    return {
        "schemaVersion": profile.schema_version,
        "profileId": profile.profile_id,
        "region": profile.region,
        "tenancyId": profile.tenancy_id,
        "resource": _plain(profile.resource),
        "ownership": _plain(profile.ownership),
        "capabilities": _plain(profile.capabilities),
        "freshnessPolicy": _plain(profile.freshness_policy),
        "provider": _plain(profile.provider),
        "topology": _plain(profile.topology),
        "serviceObjectives": _plain(profile.service_objectives),
        **_plain(profile.extra),
    }


def _evidence_profile_document(profile: BoundEvidenceProfile) -> dict[str, object]:
    return {
        "id": profile.profile_id,
        "version": profile.version,
        "targetId": profile.target_id,
        "journey": profile.journey,
        "requirements": [
            {"source": source, "classification": classification}
            for source, classification in profile.requirements
        ],
    }


def _runbook_document(runbook: DiagnosticRunbook) -> dict[str, object]:
    return {
        "id": runbook.runbook_id,
        "version": runbook.version,
        "steps": [
            {
                "id": step.step_id,
                "adapter": step.adapter,
                "source": step.source,
                "required": step.required,
                "timeoutSeconds": step.timeout_seconds,
                "retryClass": step.retry_class,
                "requiredPermission": step.required_permission,
                "outputSchema": step.output_schema,
                "idempotencyKeyTemplate": step.idempotency_key_template,
            }
            for step in runbook.steps
        ],
    }


def _bundle_document(bundle: EvidenceBundle) -> dict[str, object]:
    return {
        "schemaVersion": bundle.schema_version,
        "bundleId": bundle.bundle_id,
        "incidentId": bundle.incident_id,
        "correlationId": bundle.correlation_id,
        "profileRef": bundle.profile_ref,
        "profileDigest": bundle.provenance["profileDigest"],
        "provenance": _plain(bundle.provenance),
        "sourcePrecedence": _plain(bundle.source_precedence),
        "evidence": _plain(bundle.evidence),
        "retention": _plain(bundle.retention),
        "assessment": _plain(bundle.assessment),
        **_plain(bundle.extra),
    }


def _timeline_digest(events: list[IncidentEvent]) -> str:
    return _digest(
        [
            {
                "eventDigest": _digest(IncidentEvent.to_dict(event)),
                "payloadRef": event.payload_ref,
            }
            for event in events
        ]
    )


def _receipt_document(receipt: DiagnosisReceipt) -> dict[str, object]:
    suppression = receipt.suppression
    suppression_document = None
    if suppression is not None:
        suppression_document = {
            "state": suppression.state,
            "reasonCode": suppression.reason_code,
            "evidenceRef": suppression.evidence_ref,
            "kind": suppression.kind,
            "changeId": suppression.change_id,
        }
    return {
        "incidentId": receipt.incident_id,
        "triggerEventId": receipt.trigger_event_id,
        "triggerEventDigest": receipt.trigger_event_digest,
        "tenancyId": receipt.tenancy_id,
        "compartmentId": receipt.compartment_id,
        "resourceId": receipt.resource_id,
        "listenerName": receipt.listener_name,
        "serviceName": receipt.service_name,
        "producer": receipt.producer,
        "source": receipt.source,
        "sourceQueryOrRule": receipt.source_query_or_rule,
        "correlationId": receipt.correlation_id,
        "timelineDigest": receipt.timeline_digest,
        "targetProfileRef": receipt.target_profile_ref,
        "targetProfileDigest": receipt.target_profile_digest,
        "requiredEvidenceProfileRef": receipt.required_evidence_profile_ref,
        "requiredEvidenceProfileDigest": receipt.required_evidence_profile_digest,
        "runbookRef": receipt.runbook_ref,
        "runbookDigest": receipt.runbook_digest,
        "policyDigest": receipt.policy_digest,
        "bundleId": receipt.bundle_id,
        "bundleDigest": receipt.bundle_digest,
        "status": receipt.status,
        "blockingGaps": list(receipt.blocking_gaps),
        "optionalGaps": list(receipt.optional_gaps),
        "suppression": suppression_document,
    }


def _event(
    *,
    event_id: str = "evt-1",
    state: str = "firing",
    source: str = "monitoring",
    tenancy_id: str = "tenant-a",
    compartment_id: str = "comp-a",
    resource_id: str = "db-a",
    correlation_id: str = "corr-db-a",
    signature: str = "listener unavailable",
    source_query_or_rule: str = "listener-v1",
) -> IncidentEvent:
    digest = hashlib.sha256(event_id.encode()).hexdigest()
    return IncidentEvent.from_dict(
        {
            "schemaVersion": "1.1", "eventId": event_id, "correlationId": correlation_id,
            "idempotencyKey": "delivery-" + event_id, "occurredAt": "2026-07-30T11:59:00Z",
            "ingestedAt": "2026-07-30T12:00:00Z", "tenancyId": tenancy_id, "producer": "local.fixture",
            "source": source, "sourceQueryOrRule": source_query_or_rule,
            "resource": {"id": resource_id, "type": "database", "compartmentId": compartment_id},
            "databaseIdentity": {"dbUniqueName": "orders"}, "signalType": "availability",
            "severity": "critical", "signature": signature, "dimensions": {
                "component": "listener", "action": "listener-restart", "changeId": "chg-1",
                "listenerName": "listener-catalog-001", "serviceName": "orders-service",
            }, "state": state, "payloadRef": f"object://evidence/sha256:{digest}",
        }, trusted_now="2026-07-30T12:00:00Z",
    )


def _scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=event.tenancy_id, producer=event.producer, resource_id=event.resource["id"],
        compartment_id=event.resource["compartmentId"], source=event.source,
        event_id=event.event_id, correlation_id=event.correlation_id,
        idempotency_key=event.idempotency_key, payload_ref=event.payload_ref,
        trusted_now="2026-07-30T12:00:00Z",
        provider_delivery_id=f"provider:{event.producer}:{event.event_id}",
    )


def _profile_payload(
    *,
    target_id: str = "db-a",
    tenancy_id: str = "tenant-a",
    compartment_id: str = "comp-a",
    max_age_seconds: int = 300,
    dbm_tier: str = "full",
    profile_id_target: str | None = None,
) -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "profileId": f"dbtp/us-ashburn-1/{profile_id_target or target_id}",
        "region": "us-ashburn-1",
        "tenancyId": tenancy_id,
        "resource": {"ocid": target_id, "type": "database", "compartmentId": compartment_id},
        "ownership": {"team": "database-platform"}, "capabilities": {"dbmTier": dbm_tier},
        "freshnessPolicy": {"maxAgeSeconds": max_age_seconds},
        "topology": {"listenerName": "listener-catalog-001", "serviceName": "orders-service"},
    }


def _profile(**overrides: object) -> DatabaseTargetProfile:
    return DatabaseTargetProfile.from_dict(_profile_payload(**overrides))


def _evidence_profile_payload(
    *,
    target_id: str = "db-a",
    journey: str = "listener-diagnosis",
    requirements: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    return {
        "id": "listener-v1", "version": "1", "targetId": target_id, "journey": journey,
        "requirements": [
            {"source": "target", "classification": "required_current"},
            {"source": "dbm", "classification": "required_current"},
            {"source": "connection-probe", "classification": "required_current"},
            {"source": "ops-insights", "classification": "optional_enrichment"},
        ] if requirements is None else requirements,
    }


def _evidence_profile(**overrides: object) -> BoundEvidenceProfile:
    return BoundEvidenceProfile.from_dict(_evidence_profile_payload(**overrides))


def _runbook_payload(
    *,
    steps: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    return {
        "id": "listener-diagnosis", "version": "1",
        "steps": [
            {
                "id": "target", "adapter": "validate-target", "source": "target", "required": True,
                "timeoutSeconds": 10, "retryClass": "none", "requiredPermission": "profile:read",
                "outputSchema": "target-validation/v1",
                "idempotencyKeyTemplate": "${incidentId}|${triggerEventId}|${bundleDigest}|target",
            },
            {
                "id": "health", "adapter": "dbm-current-health", "source": "dbm", "required": True,
                "timeoutSeconds": 30, "retryClass": "none", "requiredPermission": "dbm:health:read",
                "outputSchema": "dbm-current-health/v1",
                "idempotencyKeyTemplate": "${incidentId}|${triggerEventId}|${bundleDigest}|health",
            },
            {
                "id": "probe", "adapter": "connection-probe", "source": "connection-probe", "required": True,
                "timeoutSeconds": 15, "retryClass": "none", "requiredPermission": "probe:readonly",
                "outputSchema": "connection-probe/v1",
                "idempotencyKeyTemplate": "${incidentId}|${triggerEventId}|${bundleDigest}|probe",
            },
            {
                "id": "history", "adapter": "ops-insights-enrichment", "source": "ops-insights", "required": False,
                "timeoutSeconds": 30, "retryClass": "none", "requiredPermission": "ops-insights:read",
                "outputSchema": "ops-insights-enrichment/v1",
                "idempotencyKeyTemplate": "${incidentId}|${triggerEventId}|${bundleDigest}|history",
            },
        ] if steps is None else steps,
    }


def _runbook(**overrides: object) -> DiagnosticRunbook:
    return DiagnosticRunbook.from_dict(_runbook_payload(**overrides))


def _runbook_with_dbm_optional() -> DiagnosticRunbook:
    steps = [dict(step) for step in _runbook_payload()["steps"]]
    steps[1]["required"] = False
    return _runbook(steps=steps)


def _evidence_contracts() -> dict[str, dict[str, str]]:
    contracts = {
        "monitoring": {
            "metricOrQuery": "listener-v1",
            "parser": "monitoring-typed-v1",
            "deploymentCoverage": "tested-local",
        },
        "target": {
            "metricOrQuery": "target-profile-v1",
            "parser": "target-typed-v1",
            "deploymentCoverage": "tested-local",
        },
        "dbm": {
            "metricOrQuery": "dbm-current-health-v1",
            "parser": "dbm-typed-v1",
            "deploymentCoverage": "tested-local",
        },
        "connection-probe": {
            "metricOrQuery": "listener-probe-v1",
            "parser": "connection-probe-typed-v1",
            "deploymentCoverage": "tested-local",
        },
        "ops-insights": {
            "metricOrQuery": "ops-insights-enrichment-v1",
            "parser": "ops-insights-typed-v1",
            "deploymentCoverage": "tested-local",
        },
    }
    for contract in contracts.values():
        contract.update(
            {
                "listenerName": "listener-catalog-001",
                "serviceName": "orders-service",
                "capability": "read",
                "collectorIdentity": "collector-local-v1",
                "iamEvidenceRef": REF,
            }
        )
    return contracts


def _evidence_record(
    source: str,
    freshness: str,
    *,
    entity_ref: str = "db-a",
    timing: str = "current",
    value: str | None = None,
    metric_or_query: str | None = None,
    parser: str | None = None,
    deployment_coverage: str = "tested-local",
    collection_outcome: str = "collected",
    result_digest: str | None = None,
    trigger_event_id: str = "evt-1",
    trigger_event_digest: str = "",
) -> dict[str, object]:
    pointer = "object://evidence/sha256:" + hashlib.sha256(source.encode()).hexdigest()
    times = {
        "current": (
            "2026-07-30T11:59:00Z",
            "2026-07-30T11:59:01Z",
            "2026-07-30T11:59:02Z",
            "2026-07-30T11:59:03Z",
        ),
        "stale": (
            "2026-07-30T11:00:00Z",
            "2026-07-30T11:00:01Z",
            "2026-07-30T11:00:02Z",
            "2026-07-30T11:00:03Z",
        ),
        "future": (
            "2026-07-30T12:01:00Z",
            "2026-07-30T12:01:01Z",
            "2026-07-30T12:01:02Z",
            "2026-07-30T12:01:03Z",
        ),
    }
    observed, collected, ingested, available = times[timing]
    contract = _evidence_contracts()[source]
    record = {
        "source": source,
        "entityRef": entity_ref,
        "metricOrQuery": metric_or_query or contract["metricOrQuery"],
        "parser": parser or contract["parser"],
        "deploymentCoverage": deployment_coverage,
        "listenerName": contract["listenerName"],
        "serviceName": contract["serviceName"],
        "collectionOutcome": collection_outcome,
        "freshness": freshness,
        "capability": contract["capability"],
        "collectorIdentity": contract["collectorIdentity"],
        "iamEvidenceRef": contract["iamEvidenceRef"],
        "triggerEventId": trigger_event_id,
        "triggerEventDigest": trigger_event_digest,
        "rawEvidenceRef": pointer,
        "observedAt": observed,
        "collectedAt": collected,
        "ingestedAt": ingested,
        "availableAt": available,
    }
    if value is not None:
        record["value"] = value
    record["resultDigest"] = result_digest or _digest(record)
    return record


def _bundle(
    incident_id: str,
    *,
    profile_digest: str,
    bundle_id: str | None = None,
    correlation_id: str = "corr-db-a",
    profile_ref: str = "dbtp/us-ashburn-1/db-a",
    provenance_target: str = "db-a",
    provenance_tenancy: str = "tenant-a",
    provenance_compartment: str = "comp-a",
    declared_profile_digest: str | None = None,
    entity_ref: str = "db-a",
    entity_overrides: Mapping[str, str] | None = None,
    monitoring: str = "fresh",
    target: str = "fresh",
    dbm: str = "fresh",
    probe: str = "fresh",
    ops: str = "missing",
    monitoring_timing: str = "current",
    target_timing: str = "current",
    dbm_timing: str = "current",
    probe_timing: str = "current",
    ops_timing: str = "current",
    values: Mapping[str, str] | None = None,
    metric_overrides: Mapping[str, str] | None = None,
    parser_overrides: Mapping[str, str] | None = None,
    coverage_overrides: Mapping[str, str] | None = None,
    outcome_overrides: Mapping[str, str] | None = None,
    result_digest_overrides: Mapping[str, str] | None = None,
    trigger_event_id: str = "evt-1",
    trigger_event_digest: str | None = None,
) -> EvidenceBundle:
    declared_digest = declared_profile_digest or profile_digest
    bound_event_digest = trigger_event_digest or _digest(
        IncidentEvent.to_dict(
            _event(
                event_id=trigger_event_id,
                tenancy_id=provenance_tenancy,
                compartment_id=provenance_compartment,
                resource_id=provenance_target,
                correlation_id=correlation_id,
            )
        )
    )
    rows = [
        (source, freshness)
        for source, freshness in (
            ("monitoring", monitoring),
            ("target", target),
            ("dbm", dbm),
            ("connection-probe", probe),
            ("ops-insights", ops),
        )
        if freshness != "missing"
    ]
    return EvidenceBundle.from_dict({
        "schemaVersion": "1.0",
        "bundleId": bundle_id or f"eb/{incident_id}/1",
        "incidentId": incident_id,
        "correlationId": correlation_id,
        "profileRef": profile_ref,
        "profileDigest": declared_digest,
        "provenance": {
            "collector": "local",
            "runId": "run-1",
            "region": "us-ashburn-1",
            "target": provenance_target,
            "compartmentId": provenance_compartment,
            "tenancyId": provenance_tenancy,
            "profileDigest": declared_digest,
            "listenerName": "listener-catalog-001",
            "serviceName": "orders-service",
            "triggerEventId": trigger_event_id,
            "triggerEventDigest": bound_event_digest,
            "collectorIdentity": "collector-local-v1",
            "iamEvidenceRef": REF,
        },
        "evidence": [
            _evidence_record(
                source,
                freshness,
                entity_ref=(entity_overrides or {}).get(source, entity_ref),
                timing={
                    "monitoring": monitoring_timing,
                    "target": target_timing,
                    "dbm": dbm_timing,
                    "connection-probe": probe_timing,
                    "ops-insights": ops_timing,
                }[source],
                value=(values or {}).get(source),
                metric_or_query=(metric_overrides or {}).get(source),
                parser=(parser_overrides or {}).get(source),
                deployment_coverage=(coverage_overrides or {}).get(
                    source,
                    "tested-local",
                ),
                collection_outcome=(outcome_overrides or {}).get(
                    source,
                    "collected",
                ),
                result_digest=(result_digest_overrides or {}).get(source),
                trigger_event_id=trigger_event_id,
                trigger_event_digest=bound_event_digest,
            )
            for source, freshness in rows
        ],
        "retention": {"expiresAt": "2026-07-31T12:00:00Z"},
    })


class IncidentDiagnosisPipelineRedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timeline = IncidentTimeline({"monitoring": 60})
        source_event = _event()
        self.incident_id = self.timeline.ingest(
            source_event,
            invocation_scope=_scope(source_event),
        ).incident_id
        self.event = self.timeline.incident(self.incident_id).events[0]
        self.plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        self.ledger = AtomicDiagnosisLedger()
        self.authorizer = LocalSuppressionAuthorizer(issuers={"change-system": "key-1"})
        self.pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )

    def _request(self, *, incident_id: str | None = None, trigger_event_id: str = "evt-1", bundle: EvidenceBundle | None = None, suppression_attempt: SuppressionAttempt | None = None) -> DiagnosisRequest:
        selected_incident = incident_id or self.incident_id
        return DiagnosisRequest(
            selected_incident,
            trigger_event_id,
            bundle or _bundle(selected_incident, profile_digest=self.plan.profile_digest),
            suppression_attempt,
        )

    def _suppression_candidate(
        self,
        *,
        approved: bool = True,
        kind: str = "maintenance",
        component: str = "listener",
    ) -> SuppressionEvidence:
        return SuppressionEvidence.from_dict(
            {
                "kind": kind,
                "resourceId": "db-a",
                "component": component,
                "action": "listener-restart",
                "changeId": "chg-1",
                "approved": approved,
                "startsAt": "2026-07-30T11:00:00Z",
                "endsAt": "2026-07-30T13:00:00Z",
                "evidenceRef": REF,
            }
        )

    def _suppression_claims(
        self,
        candidate: SuppressionEvidence,
        *,
        event: IncidentEvent | None = None,
        issuer: str = "change-system",
        key_id: str = "key-1",
    ) -> dict[str, object]:
        # This expanded exact schema is part of the V1b RED: the current
        # authorizer must be hardened to bind the event and approval state,
        # rather than issuing a reusable resource/window-only capability.
        selected_event = event or self.event
        return {
            "tenancyId": selected_event.tenancy_id,
            "compartmentId": selected_event.resource["compartmentId"],
            "resourceId": candidate.resource_id,
            "component": candidate.component,
            "action": candidate.action,
            "changeId": candidate.change_id,
            "startsAt": candidate.starts_at,
            "endsAt": candidate.ends_at,
            "eventId": selected_event.event_id,
            "eventDigest": _digest(IncidentEvent.to_dict(selected_event)),
            "correlationId": selected_event.correlation_id,
            "producer": selected_event.producer,
            "source": selected_event.source,
            "signature": selected_event.signature,
            "kind": candidate.kind,
            "approved": candidate.approved,
            "issuer": issuer,
            "keyId": key_id,
            "policyVersion": "1",
            "evidenceRef": candidate.evidence_ref,
            "expiresAt": "2026-07-30T14:00:00Z",
        }

    def test_request_surface_is_typed_and_cannot_accept_caller_target_profile_or_replay_strings(self) -> None:
        with self.assertRaises(TypeError):
            self.pipeline.diagnose(self._request(), target_id="db-a", profile_digest="x", replay_key="raw")  # type: ignore[call-arg]

    def test_retrieves_exact_retained_event_and_validates_all_identity_bindings(self) -> None:
        invalid_requests = (
            self._request(incident_id="incident:fake"),
            self._request(trigger_event_id="evt-other"),
            self._request(
                bundle=_bundle(
                    "incident:other",
                    profile_digest=self.plan.profile_digest,
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    correlation_id="corr-other",
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    profile_ref="dbtp/us-ashburn-1/db-other",
                    provenance_target="db-other",
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    provenance_tenancy="tenant-other",
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    provenance_compartment="comp-other",
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    declared_profile_digest="sha256:" + ("b" * 64),
                )
            ),
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    entity_overrides={"dbm": "db-other"},
                )
            ),
        )
        for request in invalid_requests:
            with self.subTest(request=request), self.assertRaises(DiagnosisBindingError):
                self.pipeline.diagnose(request)
        self.assertEqual(self.ledger.execution_count, 0)

        other_compartment_plan = BoundDiagnosisPlan.bind(
            profile=_profile(compartment_id="comp-other"),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        other_compartment_ledger = AtomicDiagnosisLedger()
        other_compartment_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=other_compartment_plan,
            atomic_ledger=other_compartment_ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            other_compartment_pipeline.diagnose(
                DiagnosisRequest(
                    self.incident_id,
                    self.event.event_id,
                    _bundle(
                        self.incident_id,
                        profile_digest=other_compartment_plan.profile_digest,
                        provenance_compartment="comp-other",
                    ),
                )
            )
        self.assertEqual(other_compartment_ledger.execution_count, 0)

    def test_listener_diagnosis_rejects_genuinely_absent_event_identity(self) -> None:
        for missing_dimension in ("listenerName", "serviceName"):
            with self.subTest(missing_dimension=missing_dimension):
                event_id = f"evt-missing-{missing_dimension}"
                payload = IncidentEvent.to_dict(_event(event_id=event_id))
                payload["dimensions"].pop(missing_dimension)
                event = IncidentEvent.from_dict(payload, trusted_now=NOW)
                timeline = IncidentTimeline({"monitoring": 60})
                incident_id = timeline.ingest(
                    event,
                    invocation_scope=_scope(event),
                ).incident_id
                ledger = AtomicDiagnosisLedger()
                pipeline = IncidentDiagnosisPipeline(
                    timeline=timeline,
                    bound_plan=self.plan,
                    atomic_ledger=ledger,
                    suppression_authorizer=self.authorizer,
                    clock=lambda: NOW,
                )
                request = DiagnosisRequest(
                    incident_id,
                    event_id,
                    _bundle(
                        incident_id,
                        profile_digest=self.plan.profile_digest,
                    ),
                )
                with self.assertRaises(DiagnosisBindingError):
                    pipeline.diagnose(request)
                self.assertEqual(ledger.execution_count, 0)

    def test_bound_plan_exposes_canonical_digests_for_typed_profile_evidence_profile_and_runbook(self) -> None:
        self.assertEqual(self.plan.profile_digest, _digest(_profile_document(self.plan.profile)))
        self.assertEqual(
            self.plan.evidence_profile_digest,
            _digest(_evidence_profile_document(self.plan.evidence_profile)),
        )
        self.assertEqual(
            self.plan.runbook_digest,
            _digest(_runbook_document(self.plan.runbook)),
        )
        self.assertEqual(
            self.plan.policy_digest,
            _digest(
                {
                    "profileDigest": self.plan.profile_digest,
                    "evidenceProfileDigest": self.plan.evidence_profile_digest,
                    "runbookDigest": self.plan.runbook_digest,
                    "allowedTriggerSources": ["monitoring"],
                    "allowedSignatures": ["listener unavailable"],
                    "allowedSourceQueryOrRules": ["listener-v1"],
                    "evidenceContracts": _evidence_contracts(),
                }
            ),
        )

    def test_bound_plan_rejects_target_journey_source_and_trigger_mismatches(self) -> None:
        cases = (
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(target_id="db-other"),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(journey="fra-diagnosis"),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(),
                "runbook": _runbook_with_dbm_optional(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"ops-insights"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"archiver stalled"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(dbm_tier="disabled"),
                "evidence_profile": _evidence_profile(),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(),
                "evidence_profile": _evidence_profile(),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"unreviewed-v999"},
                "evidence_contracts": _evidence_contracts(),
            },
            {
                "profile": _profile(
                    target_id="db-other",
                    profile_id_target="db-a",
                ),
                "evidence_profile": _evidence_profile(target_id="db-other"),
                "runbook": _runbook(),
                "allowed_trigger_sources": {"monitoring"},
                "allowed_signatures": {"listener unavailable"},
                "allowed_source_query_or_rules": {"listener-v1"},
                "evidence_contracts": _evidence_contracts(),
            },
        )
        for values in cases:
            with self.subTest(values=values), self.assertRaises(ValueError):
                BoundDiagnosisPlan.bind(**values)

    def test_runbook_steps_require_bounded_read_only_execution_metadata(self) -> None:
        base_step = dict(_runbook_payload()["steps"][0])
        for field in (
            "timeoutSeconds",
            "retryClass",
            "requiredPermission",
            "outputSchema",
            "idempotencyKeyTemplate",
        ):
            step = dict(base_step)
            del step[field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                _runbook(steps=[step])

        for field, value in (
            ("timeoutSeconds", 0),
            ("retryClass", "unbounded"),
            ("requiredPermission", "database:write"),
            ("outputSchema", ""),
            ("idempotencyKeyTemplate", ""),
        ):
            step = {**base_step, field: value}
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                _runbook(steps=[step])

    def test_bound_plan_snapshots_caller_policy_sets_and_rejects_later_alias_mutation(self) -> None:
        sources = {"monitoring"}
        signatures = {"listener unavailable"}
        rules = {"listener-v1"}
        contracts = _evidence_contracts()
        plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources=sources,
            allowed_signatures=signatures,
            allowed_source_query_or_rules=rules,
            evidence_contracts=contracts,
        )
        policy_digest = plan.policy_digest
        sources.add("partner")
        signatures.add("archiver stalled")
        rules.add("unreviewed-v999")
        contracts["dbm"]["metricOrQuery"] = "unreviewed-db-query"
        self.assertEqual(plan.allowed_trigger_sources, ("monitoring",))
        self.assertEqual(plan.allowed_signatures, ("listener unavailable",))
        self.assertEqual(plan.allowed_source_query_or_rules, ("listener-v1",))
        self.assertEqual(
            plan.evidence_contracts["dbm"]["metricOrQuery"],
            "dbm-current-health-v1",
        )
        self.assertEqual(plan.policy_digest, policy_digest)
        with self.assertRaises(TypeError):
            plan.evidence_contracts["dbm"]["metricOrQuery"] = "mutated"  # type: ignore[index]

        for source, signature in (
            ("partner", "listener unavailable"),
            ("monitoring", "archiver stalled"),
        ):
            timeline = IncidentTimeline({source: 60})
            event = _event(source=source, signature=signature)
            incident_id = timeline.ingest(
                event,
                invocation_scope=_scope(event),
            ).incident_id
            pipeline = IncidentDiagnosisPipeline(
                timeline=timeline,
                bound_plan=plan,
                atomic_ledger=AtomicDiagnosisLedger(),
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            with self.subTest(source=source, signature=signature), self.assertRaises(
                DiagnosisBindingError
            ):
                pipeline.diagnose(
                    DiagnosisRequest(
                        incident_id,
                        event.event_id,
                        _bundle(
                            incident_id,
                            profile_digest=plan.profile_digest,
                        ),
                    )
                )

    def test_bound_plan_detects_post_binding_mutation_of_every_bound_artifact(self) -> None:
        for artifact in ("profile", "evidence_profile", "runbook"):
            plan = BoundDiagnosisPlan.bind(
                profile=_profile(),
                evidence_profile=_evidence_profile(),
                runbook=_runbook(),
                allowed_trigger_sources={"monitoring"},
                allowed_signatures={"listener unavailable"},
                allowed_source_query_or_rules={"listener-v1"},
                evidence_contracts=_evidence_contracts(),
            )
            if artifact == "profile":
                object.__setattr__(plan.profile, "tenancy_id", "tenant-other")
            elif artifact == "evidence_profile":
                object.__setattr__(plan.evidence_profile, "target_id", "db-other")
            else:
                object.__setattr__(plan.runbook, "version", "altered")
            ledger = AtomicDiagnosisLedger()
            pipeline = IncidentDiagnosisPipeline(
                timeline=self.timeline,
                bound_plan=plan,
                atomic_ledger=ledger,
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            request = DiagnosisRequest(
                self.incident_id,
                self.event.event_id,
                _bundle(
                    self.incident_id,
                    profile_digest=plan.profile_digest,
                ),
            )
            with self.subTest(artifact=artifact), self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(request)
            self.assertEqual(ledger.execution_count, 0)

    def test_stored_event_attestation_is_rechecked_before_diagnosis(self) -> None:
        object.__setattr__(self.event, "signature", "altered signature")
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(self._request())
        self.assertEqual(self.ledger.execution_count, 0)

    def test_missing_required_evidence_is_fail_closed_and_optional_gap_remains_visible(self) -> None:
        result = self.pipeline.diagnose(
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    dbm="missing",
                )
            )
        )
        self.assertIsInstance(result, DiagnosisResult)
        self.assertIsInstance(result.receipt, DiagnosisReceipt)
        self.assertEqual(result.receipt.status, "inconclusive")
        self.assertEqual(result.receipt.blocking_gaps, ("dbm",))
        self.assertEqual(result.receipt.optional_gaps, ("ops-insights",))
        self.assertEqual(result.hypotheses, ())
        self.assertIsInstance(result.escalation, HumanEscalation)

    def test_non_firing_events_cannot_trigger_but_later_cleared_event_does_not_erase_firing_event(self) -> None:
        for state in ("cleared", "observed"):
            event = _event(event_id=state, state=state)
            timeline = IncidentTimeline({"monitoring": 60})
            incident_id = timeline.ingest(event, invocation_scope=_scope(event)).incident_id
            pipe = IncidentDiagnosisPipeline(
                timeline=timeline,
                bound_plan=self.plan,
                atomic_ledger=AtomicDiagnosisLedger(),
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            with self.subTest(state=state), self.assertRaises(ValueError):
                pipe.diagnose(
                    self._request(
                        incident_id=incident_id,
                        trigger_event_id=state,
                        bundle=_bundle(
                            incident_id,
                            profile_digest=self.plan.profile_digest,
                        ),
                    )
                )

        cleared = _event(event_id="evt-clear", state="cleared")
        retained = self.timeline.ingest(cleared, invocation_scope=_scope(cleared))
        self.assertEqual(retained.incident_id, self.incident_id)
        result = self.pipeline.diagnose(self._request(trigger_event_id="evt-1"))
        self.assertEqual(result.receipt.trigger_event_id, "evt-1")
        retained_events = self.timeline.incident(self.incident_id).events
        self.assertEqual(len(retained_events), 2)
        self.assertEqual(
            result.receipt.timeline_digest,
            _timeline_digest(retained_events),
        )
        self.assertEqual(
            result.escalation.timeline_digest,
            result.receipt.timeline_digest,
        )

    def test_required_and_trigger_source_freshness_states_fail_closed(self) -> None:
        for argument, source in (
            ("target", "target"),
            ("dbm", "dbm"),
            ("probe", "connection-probe"),
        ):
            for state in ("stale", "missing", "unauthorized", "unsupported", "future"):
                pipeline = IncidentDiagnosisPipeline(
                    timeline=self.timeline,
                    bound_plan=self.plan,
                    atomic_ledger=AtomicDiagnosisLedger(),
                    suppression_authorizer=self.authorizer,
                    clock=lambda: NOW,
                )
                result = pipeline.diagnose(
                    self._request(
                        bundle=_bundle(
                            self.incident_id,
                            profile_digest=self.plan.profile_digest,
                            **{argument: state},
                        )
                    )
                )
                with self.subTest(source=source, freshness=state):
                    self.assertEqual(result.receipt.status, "inconclusive")
                    self.assertIn(source, result.receipt.blocking_gaps)
                    self.assertEqual(result.hypotheses, ())
                    self.assertIsInstance(result.escalation, HumanEscalation)

        for timing_argument, source in (
            ("monitoring_timing", "monitoring"),
            ("target_timing", "target"),
            ("dbm_timing", "dbm"),
            ("probe_timing", "connection-probe"),
        ):
            for timing in ("stale", "future"):
                pipeline = IncidentDiagnosisPipeline(
                    timeline=self.timeline,
                    bound_plan=self.plan,
                    atomic_ledger=AtomicDiagnosisLedger(),
                    suppression_authorizer=self.authorizer,
                    clock=lambda: NOW,
                )
                result = pipeline.diagnose(
                    self._request(
                        bundle=_bundle(
                            self.incident_id,
                            profile_digest=self.plan.profile_digest,
                            **{timing_argument: timing},
                        )
                    )
                )
                with self.subTest(source=source, label="fresh", timing=timing):
                    self.assertEqual(result.receipt.status, "inconclusive")
                    self.assertIn(source, result.receipt.blocking_gaps)
                    self.assertEqual(result.hypotheses, ())

        for state in ("stale", "missing"):
            pipeline = IncidentDiagnosisPipeline(
                timeline=self.timeline,
                bound_plan=self.plan,
                atomic_ledger=AtomicDiagnosisLedger(),
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            result = pipeline.diagnose(
                self._request(
                    bundle=_bundle(
                        self.incident_id,
                        profile_digest=self.plan.profile_digest,
                        monitoring=state,
                    )
                )
            )
            with self.subTest(source="monitoring", freshness=state):
                self.assertEqual(result.receipt.status, "inconclusive")
                self.assertIn("monitoring", result.receipt.blocking_gaps)
                self.assertEqual(result.hypotheses, ())

        unsupported_event = _event(event_id="evt-partner", source="partner")
        unsupported_timeline = IncidentTimeline({"partner": 60})
        unsupported_incident = unsupported_timeline.ingest(
            unsupported_event,
            invocation_scope=_scope(unsupported_event),
        ).incident_id
        unsupported_pipeline = IncidentDiagnosisPipeline(
            timeline=unsupported_timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            unsupported_pipeline.diagnose(
                DiagnosisRequest(
                    unsupported_incident,
                    unsupported_event.event_id,
                    _bundle(
                        unsupported_incident,
                        profile_digest=self.plan.profile_digest,
                    ),
                )
            )

        wrong_signature_event = _event(
            event_id="evt-wrong-signature",
            signature="archiver stalled",
        )
        wrong_signature_timeline = IncidentTimeline({"monitoring": 60})
        wrong_signature_incident = wrong_signature_timeline.ingest(
            wrong_signature_event,
            invocation_scope=_scope(wrong_signature_event),
        ).incident_id
        wrong_signature_pipeline = IncidentDiagnosisPipeline(
            timeline=wrong_signature_timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            wrong_signature_pipeline.diagnose(
                DiagnosisRequest(
                    wrong_signature_incident,
                    wrong_signature_event.event_id,
                    _bundle(
                        wrong_signature_incident,
                        profile_digest=self.plan.profile_digest,
                    ),
                )
            )

        wrong_rule_event = _event(
            event_id="evt-wrong-rule",
            source_query_or_rule="unreviewed-v999",
        )
        wrong_rule_timeline = IncidentTimeline({"monitoring": 60})
        wrong_rule_incident = wrong_rule_timeline.ingest(
            wrong_rule_event,
            invocation_scope=_scope(wrong_rule_event),
        ).incident_id
        wrong_rule_pipeline = IncidentDiagnosisPipeline(
            timeline=wrong_rule_timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            wrong_rule_pipeline.diagnose(
                DiagnosisRequest(
                    wrong_rule_incident,
                    wrong_rule_event.event_id,
                    _bundle(
                        wrong_rule_incident,
                        profile_digest=self.plan.profile_digest,
                    ),
                )
            )

    def test_conflicting_fresh_current_evidence_is_inconclusive_and_retains_contradictions(self) -> None:
        bundle = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            values={
                "dbm": "healthy",
                "connection-probe": "failed",
            },
        )
        result = self.pipeline.diagnose(self._request(bundle=bundle))
        refs = {
            record["source"]: record["rawEvidenceRef"]
            for record in bundle.evidence
        }
        self.assertEqual(result.receipt.status, "inconclusive")
        self.assertEqual(result.receipt.blocking_gaps, ("conflicting-evidence",))
        self.assertTrue(result.hypotheses)
        self.assertTrue(all(item.confidence == "low" for item in result.hypotheses))
        self.assertEqual(
            {
                reference
                for item in result.hypotheses
                for reference in item.contradictory_evidence_refs
            },
            {refs["dbm"], refs["connection-probe"]},
        )
        self.assertTrue(all(item.alternatives for item in result.hypotheses))
        self.assertIsInstance(result.escalation, HumanEscalation)

    def test_freshness_age_comes_from_the_bound_target_profile_not_a_hardcoded_window(self) -> None:
        short_freshness_plan = BoundDiagnosisPlan.bind(
            profile=_profile(max_age_seconds=30),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=short_freshness_plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        result = pipeline.diagnose(
            DiagnosisRequest(
                self.incident_id,
                self.event.event_id,
                _bundle(
                    self.incident_id,
                    profile_digest=short_freshness_plan.profile_digest,
                ),
            )
        )
        self.assertEqual(result.receipt.status, "inconclusive")
        self.assertTrue(
            {"monitoring", "target", "dbm", "connection-probe"}
            <= set(result.receipt.blocking_gaps)
        )
        self.assertEqual(result.hypotheses, ())

    def test_evidence_rows_bind_query_parser_coverage_outcome_and_result_digest(self) -> None:
        for field in (
            "metricOrQuery",
            "parser",
            "deploymentCoverage",
            "collectionOutcome",
            "resultDigest",
        ):
            bundle = _bundle(
                self.incident_id,
                profile_digest=self.plan.profile_digest,
            )
            rows = [dict(row) for row in bundle.evidence]
            dbm_index = next(
                index for index, row in enumerate(rows) if row["source"] == "dbm"
            )
            rows[dbm_index].pop(field)
            if field != "resultDigest":
                rows[dbm_index]["resultDigest"] = _digest(
                    {
                        key: value
                        for key, value in rows[dbm_index].items()
                        if key != "resultDigest"
                    }
                )
            object.__setattr__(bundle, "evidence", tuple(rows))
            pipeline = IncidentDiagnosisPipeline(
                timeline=self.timeline,
                bound_plan=self.plan,
                atomic_ledger=AtomicDiagnosisLedger(),
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            with self.subTest(missing=field), self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(self._request(bundle=bundle))

        for bundle in (
            _bundle(
                self.incident_id,
                profile_digest=self.plan.profile_digest,
                result_digest_overrides={"dbm": "sha256:" + ("b" * 64)},
            ),
            _bundle(
                self.incident_id,
                profile_digest=self.plan.profile_digest,
                metric_overrides={"monitoring": "unreviewed-v999"},
            ),
            _bundle(
                self.incident_id,
                profile_digest=self.plan.profile_digest,
                metric_overrides={"dbm": "unreviewed-db-query"},
            ),
            _bundle(
                self.incident_id,
                profile_digest=self.plan.profile_digest,
                parser_overrides={"connection-probe": "unreviewed-parser"},
            ),
        ):
            pipeline = IncidentDiagnosisPipeline(
                timeline=self.timeline,
                bound_plan=self.plan,
                atomic_ledger=AtomicDiagnosisLedger(),
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            with self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(self._request(bundle=bundle))

        coverage_mismatch = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            coverage_overrides={"dbm": "untested"},
        )
        pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            pipeline.diagnose(self._request(bundle=coverage_mismatch))

        pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        result = pipeline.diagnose(
            self._request(
                bundle=_bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                    outcome_overrides={"dbm": "failed"},
                )
            )
        )
        self.assertEqual(result.receipt.status, "inconclusive")
        self.assertIn("dbm", result.receipt.blocking_gaps)
        self.assertEqual(result.hypotheses, ())

    def test_suppression_requires_typed_evidence_approved_authorization_and_exact_single_use_capability(self) -> None:
        candidate = self._suppression_candidate()
        authorization = self.authorizer.issue(
            self._suppression_claims(candidate),
            trusted_now=NOW,
        )
        self.assertIsInstance(authorization, VerifiedSuppressionAuthorization)
        request = self._request(
            suppression_attempt=SuppressionAttempt(candidate, authorization)
        )
        with patch.object(
            DiagnosticRunbook,
            "run",
            side_effect=AssertionError("suppressed diagnosis ran the runbook"),
        ) as runbook:
            first = self.pipeline.diagnose(request)
            replay = self.pipeline.diagnose(request)
        runbook.assert_not_called()
        self.assertEqual(first.receipt.status, "suppressed")
        self.assertIsInstance(first.receipt.suppression, SuppressionReceipt)
        self.assertEqual(first.receipt.suppression.state, "suppressed")
        self.assertEqual(
            first.receipt.suppression.reason_code,
            "approved_exact_scope",
        )
        self.assertEqual(first.receipt.suppression.evidence_ref, REF)
        self.assertEqual(first.receipt.suppression.kind, "maintenance")
        self.assertEqual(first.receipt.suppression.change_id, "chg-1")
        self.assertEqual(
            first.receipt.receipt_digest,
            _digest(_receipt_document(first.receipt)),
        )
        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(first.receipt.receipt_digest, replay.receipt.receipt_digest)
        self.assertEqual(first.hypotheses, ())
        self.assertEqual(self.ledger.execution_count, 1)
        self.assertEqual(len(self.timeline.incident(self.incident_id).events), 1)
        with self.assertRaises(PermissionError):
            LocalSuppressionAuthorizer.consume(
                self.authorizer,
                authorization,
                event=self.event,
                candidate=candidate,
                trusted_now=NOW,
            )

    def test_untyped_false_foreign_and_mismatched_suppression_cannot_authorize(self) -> None:
        candidate = self._suppression_candidate()
        with self.assertRaises(TypeError):
            SuppressionAttempt(candidate, object())
        with self.assertRaises(TypeError):
            DiagnosisRequest(
                self.incident_id,
                self.event.event_id,
                _bundle(
                    self.incident_id,
                    profile_digest=self.plan.profile_digest,
                ),
                {"state": "suppressed"},  # type: ignore[arg-type]
            )

        unapproved = self._suppression_candidate(approved=False)
        with self.assertRaises(PermissionError):
            self.authorizer.issue(
                self._suppression_claims(unapproved),
                trusted_now=NOW,
            )

        foreign = LocalSuppressionAuthorizer(issuers={"foreign-system": "foreign-key"})
        foreign_capability = foreign.issue(
            self._suppression_claims(
                candidate,
                issuer="foreign-system",
                key_id="foreign-key",
            ),
            trusted_now=NOW,
        )
        with self.assertRaises(PermissionError):
            self.pipeline.diagnose(
                self._request(
                    suppression_attempt=SuppressionAttempt(
                        candidate,
                        foreign_capability,
                    )
                )
            )

        mismatch = self._suppression_candidate(component="listener-other")
        mismatch_capability = self.authorizer.issue(
            self._suppression_claims(mismatch),
            trusted_now=NOW,
        )
        mismatch_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        result = mismatch_pipeline.diagnose(
            self._request(
                suppression_attempt=SuppressionAttempt(
                    mismatch,
                    mismatch_capability,
                )
            )
        )
        self.assertNotEqual(result.receipt.status, "suppressed")
        self.assertIsInstance(result.receipt.suppression, SuppressionReceipt)
        self.assertEqual(result.receipt.suppression.state, "not-suppressed")
        self.assertEqual(
            result.receipt.suppression.reason_code,
            "scope_or_time_mismatch",
        )
        self.assertEqual(result.receipt.suppression.evidence_ref, REF)

    def test_exact_replay_is_idempotent_and_true_concurrent_cold_ledger_executes_once(self) -> None:
        barrier = threading.Barrier(8)
        def run() -> DiagnosisResult:
            barrier.wait()
            return self.pipeline.diagnose(self._request())
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: run(), range(8)))
        self.assertEqual(self.ledger.execution_count, 1)
        self.assertEqual(sum(not result.replayed for result in results), 1)
        self.assertEqual(sum(result.replayed for result in results), 7)
        self.assertEqual(
            {result.receipt.receipt_digest for result in results},
            {results[0].receipt.receipt_digest},
        )
        self.assertTrue(
            all(
                (result.hypotheses, result.escalation)
                == (results[0].hypotheses, results[0].escalation)
                for result in results
            )
        )
        rebuilt_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        rebuilt_replay = rebuilt_pipeline.diagnose(self._request())
        self.assertTrue(rebuilt_replay.replayed)
        self.assertEqual(
            rebuilt_replay.receipt.receipt_digest,
            results[0].receipt.receipt_digest,
        )
        self.assertEqual(rebuilt_replay.hypotheses, results[0].hypotheses)
        self.assertEqual(rebuilt_replay.escalation, results[0].escalation)
        self.assertEqual(self.ledger.execution_count, 1)

    def test_altered_bundle_or_event_inputs_conflict_on_same_derived_replay_key(self) -> None:
        self.pipeline.diagnose(self._request())
        altered = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            bundle_id=f"eb/{self.incident_id}/2",
        )
        with self.assertRaises(DiagnosisReplayConflict):
            self.pipeline.diagnose(DiagnosisRequest(self.incident_id, "evt-1", altered))
        self.assertEqual(self.ledger.execution_count, 1)

    def test_changed_trigger_policy_conflicts_and_restrictive_policy_is_checked_before_replay(self) -> None:
        self.pipeline.diagnose(self._request())
        expanded = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring", "dbm"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        expanded_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=expanded,
            atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisReplayConflict):
            expanded_pipeline.diagnose(
                DiagnosisRequest(
                    self.incident_id,
                    self.event.event_id,
                    _bundle(
                        self.incident_id,
                        profile_digest=expanded.profile_digest,
                    ),
                )
            )

        changed_contracts = _evidence_contracts()
        changed_contracts["ops-insights"]["parser"] = "ops-insights-typed-v2"
        changed_contract_plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=changed_contracts,
        )
        self.assertNotEqual(
            changed_contract_plan.policy_digest,
            self.plan.policy_digest,
        )
        changed_contract_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=changed_contract_plan,
            atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisReplayConflict):
            changed_contract_pipeline.diagnose(
                DiagnosisRequest(
                    self.incident_id,
                    self.event.event_id,
                    _bundle(
                        self.incident_id,
                        profile_digest=changed_contract_plan.profile_digest,
                    ),
                )
            )

        restrictive = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"dbm"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        restrictive_pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=restrictive,
            atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with self.assertRaises(DiagnosisBindingError):
            restrictive_pipeline.diagnose(
                DiagnosisRequest(
                    self.incident_id,
                    self.event.event_id,
                    _bundle(
                        self.incident_id,
                        profile_digest=restrictive.profile_digest,
                    ),
                )
            )
        self.assertEqual(self.ledger.execution_count, 1)

    def test_concurrent_changed_bundle_produces_one_winner_and_one_exact_conflict(self) -> None:
        original = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
        )
        altered = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            bundle_id=f"eb/{self.incident_id}/2",
        )
        barrier = threading.Barrier(2)

        def run(bundle: EvidenceBundle) -> DiagnosisResult | DiagnosisReplayConflict:
            barrier.wait()
            try:
                return self.pipeline.diagnose(
                    DiagnosisRequest(self.incident_id, "evt-1", bundle)
                )
            except DiagnosisReplayConflict as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(run, (original, altered)))
        self.assertEqual(sum(isinstance(item, DiagnosisResult) for item in outcomes), 1)
        self.assertEqual(
            sum(isinstance(item, DiagnosisReplayConflict) for item in outcomes),
            1,
        )
        self.assertEqual(self.ledger.execution_count, 1)

    def test_shared_ledger_isolates_identical_event_text_across_authenticated_scopes(self) -> None:
        results = [self.pipeline.diagnose(self._request())]
        variants = (
            ("tenant-b", "comp-a", "db-a", "corr-db-a"),
            ("tenant-a", "comp-b", "db-a", "corr-db-a"),
            ("tenant-a", "comp-a", "db-b", "corr-db-a"),
            ("tenant-a", "comp-a", "db-a", "corr-db-b"),
        )
        for tenancy_id, compartment_id, resource_id, correlation_id in variants:
            timeline = IncidentTimeline({"monitoring": 60})
            event = _event(
                tenancy_id=tenancy_id,
                compartment_id=compartment_id,
                resource_id=resource_id,
                correlation_id=correlation_id,
            )
            incident_id = timeline.ingest(
                event,
                invocation_scope=_scope(event),
            ).incident_id
            plan = BoundDiagnosisPlan.bind(
                profile=_profile(
                    target_id=resource_id,
                    tenancy_id=tenancy_id,
                    compartment_id=compartment_id,
                ),
                evidence_profile=_evidence_profile(target_id=resource_id),
                runbook=_runbook(),
                allowed_trigger_sources={"monitoring"},
                allowed_signatures={"listener unavailable"},
                allowed_source_query_or_rules={"listener-v1"},
                evidence_contracts=_evidence_contracts(),
            )
            pipeline = IncidentDiagnosisPipeline(
                timeline=timeline,
                bound_plan=plan,
                atomic_ledger=self.ledger,
                suppression_authorizer=self.authorizer,
                clock=lambda: NOW,
            )
            bundle = _bundle(
                incident_id,
                profile_digest=plan.profile_digest,
                correlation_id=correlation_id,
                profile_ref=f"dbtp/us-ashburn-1/{resource_id}",
                provenance_target=resource_id,
                provenance_tenancy=tenancy_id,
                provenance_compartment=compartment_id,
                entity_ref=resource_id,
            )
            results.append(
                pipeline.diagnose(
                    DiagnosisRequest(incident_id, event.event_id, bundle)
                )
            )

        self.assertTrue(all(not result.replayed for result in results))
        self.assertEqual(
            {
                (
                    result.receipt.tenancy_id,
                    result.receipt.compartment_id,
                    result.receipt.resource_id,
                    result.receipt.correlation_id,
                )
                for result in results
            },
            {
                ("tenant-a", "comp-a", "db-a", "corr-db-a"),
                *variants,
            },
        )
        self.assertEqual(self.ledger.execution_count, 5)

    def test_failed_single_flight_is_not_committed_and_later_retry_can_succeed(self) -> None:
        start = threading.Barrier(4)
        producer_started = threading.Event()
        release_failure = threading.Event()

        def fail(*args: object, **kwargs: object) -> object:
            producer_started.set()
            if not release_failure.wait(timeout=2):
                raise AssertionError("test did not release failed producer")
            raise RuntimeError("bounded diagnostic failure")

        def run() -> DiagnosisResult:
            start.wait()
            return self.pipeline.diagnose(self._request())

        with patch.object(DiagnosticRunbook, "run", side_effect=fail) as runbook:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(run) for _ in range(4)]
                self.assertTrue(producer_started.wait(timeout=2))
                self.assertTrue(
                    self.ledger.wait_for_waiters(3, timeout_seconds=2),
                    "three exact-replay callers must join the in-flight reservation",
                )
                release_failure.set()
                for future in futures:
                    with self.assertRaisesRegex(
                        RuntimeError,
                        "bounded diagnostic failure",
                    ):
                        future.result(timeout=2)
            self.assertEqual(runbook.call_count, 1)
        self.assertEqual(self.ledger.execution_count, 0)

        result = self.pipeline.diagnose(self._request())
        self.assertFalse(result.replayed)
        self.assertEqual(self.ledger.execution_count, 1)

    def test_result_contains_typed_receipt_hypotheses_and_human_escalation_without_mutation_booleans(self) -> None:
        bundle = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            values={"dbm": "failed", "connection-probe": "failed"},
        )
        result = self.pipeline.diagnose(self._request(bundle=bundle))
        receipt = result.receipt
        self.assertIsInstance(receipt, DiagnosisReceipt)
        self.assertEqual(receipt.incident_id, self.incident_id)
        self.assertEqual(receipt.trigger_event_id, self.event.event_id)
        self.assertEqual(
            receipt.trigger_event_digest,
            _digest(IncidentEvent.to_dict(self.event)),
        )
        self.assertEqual(receipt.tenancy_id, self.event.tenancy_id)
        self.assertEqual(receipt.compartment_id, self.event.resource["compartmentId"])
        self.assertEqual(receipt.resource_id, self.event.resource["id"])
        self.assertEqual(receipt.producer, self.event.producer)
        self.assertEqual(receipt.source, self.event.source)
        self.assertEqual(receipt.source_query_or_rule, self.event.source_query_or_rule)
        self.assertEqual(receipt.correlation_id, self.event.correlation_id)
        self.assertEqual(
            receipt.timeline_digest,
            _timeline_digest(self.timeline.incident(self.incident_id).events),
        )
        self.assertEqual(receipt.target_profile_ref, self.plan.profile.profile_id)
        self.assertEqual(receipt.target_profile_digest, self.plan.profile_digest)
        self.assertEqual(
            receipt.required_evidence_profile_ref,
            f"{self.plan.evidence_profile.profile_id}@{self.plan.evidence_profile.version}",
        )
        self.assertEqual(
            receipt.required_evidence_profile_digest,
            self.plan.evidence_profile_digest,
        )
        self.assertEqual(
            receipt.runbook_ref,
            f"{self.plan.runbook.runbook_id}@{self.plan.runbook.version}",
        )
        self.assertEqual(receipt.runbook_digest, self.plan.runbook_digest)
        self.assertEqual(receipt.policy_digest, self.plan.policy_digest)
        self.assertEqual(receipt.bundle_id, bundle.bundle_id)
        self.assertEqual(receipt.bundle_digest, _digest(_bundle_document(bundle)))
        self.assertEqual(receipt.status, "diagnosed")
        self.assertEqual(receipt.blocking_gaps, ())
        self.assertEqual(receipt.optional_gaps, ("ops-insights",))
        self.assertEqual(
            receipt.receipt_digest,
            _digest(_receipt_document(receipt)),
        )
        self.assertTrue(result.hypotheses)
        self.assertTrue(all(isinstance(item, Hypothesis) for item in result.hypotheses))
        for hypothesis in result.hypotheses:
            self.assertIsInstance(hypothesis.name, str)
            self.assertTrue(hypothesis.name)
            self.assertIn(hypothesis.confidence, {"low", "medium", "high"})
            self.assertIsInstance(hypothesis.confidence_reason, str)
            self.assertTrue(hypothesis.confidence_reason)
            self.assertIsInstance(hypothesis.evidence_refs, tuple)
            self.assertTrue(hypothesis.evidence_refs)
            self.assertIsInstance(hypothesis.alternatives, tuple)
            self.assertTrue(hypothesis.alternatives)
            self.assertTrue(
                all(
                    isinstance(alternative, str) and alternative
                    for alternative in hypothesis.alternatives
                )
            )
            self.assertIsInstance(hypothesis.contradictory_evidence_refs, tuple)
            self.assertIsInstance(hypothesis.next_step, str)
            self.assertTrue(hypothesis.next_step)
        self.assertIsInstance(result.escalation, HumanEscalation)
        self.assertEqual(result.escalation.incident_id, self.incident_id)
        self.assertEqual(result.escalation.trigger_event_id, self.event.event_id)
        self.assertEqual(
            result.escalation.source_query_or_rule,
            self.event.source_query_or_rule,
        )
        self.assertEqual(result.escalation.bundle_digest, receipt.bundle_digest)
        self.assertEqual(
            result.escalation.target_profile_digest,
            self.plan.profile_digest,
        )
        self.assertEqual(
            result.escalation.required_evidence_profile_digest,
            self.plan.evidence_profile_digest,
        )
        self.assertEqual(result.escalation.runbook_digest, self.plan.runbook_digest)
        self.assertEqual(result.escalation.policy_digest, self.plan.policy_digest)
        self.assertEqual(result.escalation.blocking_gaps, ())
        self.assertEqual(result.escalation.optional_gaps, ("ops-insights",))
        self.assertEqual(result.escalation.timeline_evidence_ref, self.event.payload_ref)
        self.assertEqual(
            result.escalation.timeline_digest,
            receipt.timeline_digest,
        )
        self.assertEqual(result.escalation.hypotheses, result.hypotheses)
        self.assertTrue(result.escalation.decision_request)
        self.assertFalse(hasattr(result, "mutations"))
        self.assertFalse(hasattr(result, "problem_record_created"))

    def test_evidence_is_strict_pointer_only_and_side_effects_are_absent(self) -> None:
        from oci_aiops_demo.approval import ApprovalService
        from oci_aiops_demo.executor import Executor
        from oci_aiops_demo.feedback_governance import evaluate_promotion
        from oci_aiops_demo.forecast_evaluation import evaluate_forecast
        from oci_aiops_demo.problem_record import ProblemRecordRepository
        from oci_aiops_demo.safety import validate_controlled_reference
        import oci_aiops_demo.incident_diagnosis_pipeline as module

        bundle = _bundle(
            self.incident_id,
            profile_digest=self.plan.profile_digest,
            values={"dbm": "failed", "connection-probe": "failed"},
        )
        with (
            patch.object(Executor, "execute", side_effect=AssertionError("executor called")),
            patch.object(ApprovalService, "apply_approval", side_effect=AssertionError("approval called")),
            patch.object(ProblemRecordRepository, "create", side_effect=AssertionError("problem record called")),
            patch(
                "oci_aiops_demo.forecast_evaluation.evaluate_forecast",
                wraps=evaluate_forecast,
            ) as forecast,
            patch(
                "oci_aiops_demo.feedback_governance.evaluate_promotion",
                wraps=evaluate_promotion,
            ) as feedback,
        ):
            result = self.pipeline.diagnose(self._request(bundle=bundle))
        forecast.assert_not_called()
        feedback.assert_not_called()
        bundle_refs = {record["rawEvidenceRef"] for record in bundle.evidence}
        refs_by_source = {
            record["source"]: record["rawEvidenceRef"]
            for record in bundle.evidence
        }
        returned_refs = {
            reference
            for hypothesis in result.hypotheses
            for reference in hypothesis.evidence_refs
        }
        contradictory_refs = {
            reference
            for hypothesis in result.hypotheses
            for reference in hypothesis.contradictory_evidence_refs
        }
        self.assertTrue(result.hypotheses)
        self.assertTrue(returned_refs)
        self.assertTrue(returned_refs <= bundle_refs)
        self.assertTrue(contradictory_refs <= bundle_refs)
        self.assertIn(refs_by_source["dbm"], returned_refs)
        self.assertIn(refs_by_source["connection-probe"], returned_refs)
        self.assertTrue(
            all(validate_controlled_reference(reference, strict=True) for reference in returned_refs)
        )
        self.assertTrue(
            all(
                validate_controlled_reference(reference, strict=True)
                for reference in contradictory_refs
            )
        )

        source = inspect.getsource(module)
        tree = ast.parse(source)
        local_imports: set[str] = set()
        external_import_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level:
                    local_imports.add((node.module or "").split(".", 1)[0])
                elif (node.module or "") == "oci_aiops_demo":
                    local_imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif (node.module or "").startswith("oci_aiops_demo."):
                    local_imports.add((node.module or "").split(".", 1)[1].split(".", 1)[0])
                else:
                    external_import_roots.add((node.module or "").split(".", 1)[0])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("oci_aiops_demo."):
                        local_imports.add(alias.name.split(".", 2)[1])
                    else:
                        external_import_roots.add(alias.name.split(".", 1)[0])
        allowed_local_imports = {
            "canonical_json",
            "diagnostic_runbook",
            "evidence_contracts",
            "incident_event_contract",
            "incident_escalation",
            "incident_suppression",
            "incident_timeline",
            "incident_trigger_policy",
            "safety",
        }
        allowed_external_imports = {
            "__future__",
            "collections",
            "dataclasses",
            "datetime",
            "hashlib",
            "threading",
            "typing",
        }
        self.assertLessEqual(local_imports, allowed_local_imports)
        self.assertLessEqual(external_import_roots, allowed_external_imports)
        dangerous_calls = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"__import__", "compile", "eval", "exec", "open"}
        }
        dangerous_calls.update(
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
        )
        self.assertEqual(dangerous_calls, set())


if __name__ == "__main__":
    unittest.main()
