"""One local, fail-closed listener journey across PRD01 through PRD05."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from threading import RLock
from typing import Any, Sequence
import unittest

from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.detection_routing import (
    DetectionRouter,
    critical_detection_target,
)
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook, RunbookLedger
from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile, EvidenceBundle
from oci_aiops_demo.governed_approval import (
    ReplayStore,
    sign_grant,
    verify_and_consume_authorization,
)
from oci_aiops_demo.governed_execution_policy import ExecutionGate
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_suppression import (
    BoundEvidenceProfile,
    SuppressionEvidence,
    evaluate_suppression,
)
from oci_aiops_demo.incident_timeline import AuthenticatedInvocationScope, IncidentTimeline
from oci_aiops_demo.ingress import validate_event_payload
from oci_aiops_demo.log_detection_event import LogDetectionEvent
from oci_aiops_demo.log_detection_rules import IngestLabelRule, label_record
from oci_aiops_demo.models import AlarmPayload, ExecutionResult, RemediationPlan
from oci_aiops_demo.problem_record import (
    LocalCreateAuthorizer,
    ProblemRecordRepository,
)
from oci_aiops_demo.remediation_reconciliation import reconcile
from oci_aiops_demo.verifier import Verifier


ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 7, 10, 14, 2, tzinfo=timezone.utc)
TENANCY = "ocid1.tenancy.oc1..local-fixture"
COMPARTMENT = "ocid1.compartment.oc1..demo"
RESOURCE = "ocid1.database.oc1.iad.demo"
REF_A = "object://evidence/sha256:" + "a" * 64
REF_B = "object://evidence/sha256:" + "b" * 64
SECRET = b"local-e2e-governance-secret-at-least-32-bytes"
EXPECTED_FIELDS = (
    "incidentId",
    "planDigest",
    "requiredEvidenceProfile",
    "requiredEvidenceProfileDigest",
    "actionType",
    "parameters",
    "parametersDigest",
    "targetResourceId",
    "tenancyId",
    "compartmentId",
    "policyVersion",
    "executorIdentity",
    "executionGeneration",
    "approverIdentity",
    "signingKeyId",
    "nonce",
)


def _render_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("test mapping timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)


def _invocation_scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=event.tenancy_id, producer=event.producer,
        resource_id=event.resource["id"], compartment_id=event.resource["compartmentId"],
        source=event.source, event_id=event.event_id, correlation_id=event.correlation_id,
        idempotency_key=event.idempotency_key, payload_ref=event.payload_ref, trusted_now=NOW,
        provider_delivery_id=f"delivery-{event.idempotency_key}",
    )


def _incident_from_log_detection(
    event: LogDetectionEvent,
    *,
    tenancy_id: str,
    compartment_id: str,
    producer: str,
    database_unique_name: str,
    correlation_id: str,
    archived_payload_ref: str,
    trusted_now: datetime,
) -> IncidentEvent:
    """Explicit fixture-only PRD02-to-PRD03 mapping.

    Production scope authority and Log Analytics archival are intentionally
    unresolved.  The test supplies both as trusted local fixture inputs.
    """

    source_material = {
        "entity": dict(event.entity),
        "rule": dict(event.rule_or_query),
        "eventTime": event.event_time,
        "ingestTime": event.ingest_time,
        "evidenceReference": event.evidence_reference,
    }
    event_id = (
        "log:"
        + hashlib.sha256(canonicalize(source_material)).hexdigest()[:32]
    )
    dimensions = dict(event.dimensions)
    severity = dimensions.pop("severity", "critical").casefold()
    return IncidentEvent.from_dict(
        {
            "schemaVersion": "1.0",
            "eventId": event_id,
            "correlationId": correlation_id,
            "idempotencyKey": event_id,
            "occurredAt": event.event_time,
            "ingestedAt": event.ingest_time,
            "tenancyId": tenancy_id,
            "producer": producer,
            "source": "log-analytics",
            "sourceQueryOrRule": (
                f"{event.rule_or_query['id']}@{event.rule_or_query['version']}"
            ),
            "resource": {
                "id": event.entity["id"],
                "type": event.entity["type"],
                "compartmentId": compartment_id,
            },
            "databaseIdentity": {"dbUniqueName": database_unique_name},
            "signalType": "availability",
            "severity": severity,
            "signature": event.signature,
            "dimensions": dimensions,
            "state": "firing",
            "payloadRef": archived_payload_ref,
        },
        trusted_now=trusted_now,
    )


def _verification_plan_from_governed(
    plan: GovernedRemediationPlan,
) -> RemediationPlan:
    """Fixture-only compatibility mapping to the read-only verifier."""

    if not plan.validate_digest():
        raise ValueError("test mapping requires a digest-valid governed plan")
    data = plan.to_dict()
    return RemediationPlan(
        action_id=data["planId"],
        action_type=data["actionType"],
        risk_level=(
            "medium"
            if data["actionType"] == "restart_database_listener"
            else "high"
        ),
        requires_approval=True,
        summary="Fixture-only strict plan verification.",
        steps=[
            f"Require governed precondition: {item}"
            for item in data["preconditions"]
        ],
        expected_outcome=data["expectedOutcome"],
        blast_radius=(
            f"maxResources={data['blastRadius']['maxResources']};"
            f"maxListeners={data['blastRadius']['maxListeners']}"
        ),
    )


def _problem_candidate_from_recurrence(
    *,
    problem_id: str,
    current_incident_id: str,
    prior_incident_id: str,
    resource_id: str,
    service: str,
    evidence_refs: Sequence[str],
    first_seen: str | datetime,
    last_seen: str | datetime,
    created_by: str,
) -> dict[str, Any]:
    """Explicit fixture-only PRD03-to-PRD05 recurrence mapping."""

    first = _parse_time(first_seen)
    last = _parse_time(last_seen)
    if first > last:
        raise ValueError("first_seen must not be after last_seen")
    return {
        "schemaVersion": "1.1",
        "problemId": problem_id,
        "recordVersion": 1,
        "status": "candidate",
        "title": "Recurring database listener availability incident",
        "resourceScope": {"databaseId": resource_id},
        "service": service,
        "recurrenceSignature": f"listener/{resource_id}/availability",
        "recurrenceSignatureVersion": "1.0",
        "impact": {"class": "availability", "affectedServices": [service]},
        "firstSeen": _render_time(first),
        "lastSeen": _render_time(last),
        "linkedIncidentIds": [prior_incident_id, current_incident_id],
        "evidenceRefs": list(evidence_refs),
        "causalHypothesis": "Listener availability incidents recurred.",
        "causalConfidence": {
            "level": "candidate",
            "score": 0.5,
            "basis": list(evidence_refs),
        },
        "counterevidence": [],
        "knownError": {"isKnown": False, "reference": None},
        "remediationRecommendations": [
            "Review listener, registration, and topology evidence."
        ],
        "preventionRecommendations": [
            "Retain a bounded listener availability regression check."
        ],
        "owner": "database-sre",
        "slo": {
            "target": "listener availability",
            "dueAt": _render_time(last + timedelta(days=30)),
        },
        "reviewDueAt": _render_time(last + timedelta(days=1)),
        "scheduledChangeRefs": [],
        "verification": {"status": "pending", "evidenceRefs": []},
        "createdBy": created_by,
        "reviewedBy": None,
        "approvedAt": None,
        "policyVersions": {
            "correlation": "local-prd03-v1",
            "problem": "local-prd05-v1",
        },
    }


class _AtomicProblemBackend:
    """Injected deterministic CAS backend; explicitly not a production store."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._versions: dict[str, list[dict]] = {}

    def read_versions(self, problem_id: str) -> list[dict]:
        with self._lock:
            return deepcopy(self._versions.get(problem_id, []))

    def create_if_absent(self, problem_id: str, record: dict) -> bool:
        with self._lock:
            if problem_id in self._versions:
                return False
            self._versions[problem_id] = [deepcopy(record)]
            return True

    def compare_and_append(
        self,
        problem_id: str,
        expected_version: int,
        record: dict,
    ) -> bool:
        with self._lock:
            versions = self._versions.get(problem_id, [])
            if not versions or versions[-1]["recordVersion"] != expected_version:
                return False
            versions.append(deepcopy(record))
            return True


class PRD01ToPRD05LocalE2ETests(unittest.TestCase):
    def test_listener_down_traverses_prd_contracts_but_dry_run_cannot_resolve_or_mutate(self) -> None:
        # Local trusted ingress and the normalized provider event.
        payload = json.loads(
            (ROOT / "samples/alarms/database_listener_down.json").read_text()
        )
        payload["provenance"] = {"source": "local-fixture"}
        validate_event_payload(
            payload,
            allowed_compartment_id=COMPARTMENT,
            trusted_now=NOW,
            max_age_seconds=300,
            require_provenance=True,
            provenance_verifier=lambda event: (
                event.get("provenance", {}).get("source") == "local-fixture"
            ),
        )
        alarm = AlarmPayload.from_dict(payload)
        self.assertEqual(alarm.resource_id, RESOURCE)

        # PRD01: a region-scoped target profile is available before evidence
        # is associated with the incident.
        target_payload = {
            "schemaVersion": "1.0",
            "profileId": "dbtp/us-ashburn-1/aiops-demo-db",
            "tenancyId": TENANCY,
            "region": "us-ashburn-1",
            "resource": {
                "ocid": RESOURCE,
                "type": "database",
                "compartmentId": COMPARTMENT,
            },
            "provider": {
                "service": "database-service",
                "databaseVersion": "19c",
                "edition": "EE",
            },
            "topology": {
                "cdb": [{"ocid": RESOURCE, "state": "available"}],
                "instances": [
                    {"ocid": "ocid1.dbnode.oc1.iad.demo", "state": "available"}
                ],
            },
            "ownership": {"team": "database-sre", "service": "orders"},
            "serviceObjectives": {
                "availability": 0.999,
                "stabilizationSeconds": 300,
            },
            "capabilities": {
                "dbmTier": "full",
                "opsInsights": {"enabled": True},
                "logAnalytics": {"sources": ["TNSAlertLogSource"]},
            },
            "freshnessPolicy": {
                "dbmStaleAfterSeconds": 900,
                "logAnalyticsStaleAfterSeconds": 300,
            },
        }
        target = DatabaseTargetProfile.from_dict(target_payload)
        profile_digest = "sha256:" + hashlib.sha256(
            json.dumps(
                target_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()

        # PRD02: deterministic ingest-time labeling, pointer-only normalized
        # event, local routing, and the five-minute critical SLO calculation.
        rule = IngestLabelRule.from_dict(
            {
                "id": "listener-unavailable",
                "version": "1.0",
                "sourceFamily": "database-listener",
                "sourceIds": ["TNSAlertLogSource"],
                "pattern": r"TNS-12541",
                "severity": "critical",
                "signature": "database listener unavailable",
            }
        )
        label = label_record(
            rule,
            source_id="TNSAlertLogSource",
            parsed_message="TNS-12541: no listener",
            entity={"id": RESOURCE, "type": "database"},
            dimensions={
                "severity": "critical",
                "component": "listener-a",
                "action": "listener-restart",
                "changeId": "unplanned-listener-outage",
            },
        )
        self.assertIsNotNone(label)
        assert label is not None
        detection = LogDetectionEvent.from_dict(
            {
                "schemaVersion": "1.0",
                "entity": dict(label.entity),
                "source": "TNSAlertLogSource",
                "ruleOrQuery": {
                    "id": label.rule_id,
                    "version": label.rule_version,
                },
                "eventTime": "2026-07-10T14:00:00Z",
                "ingestTime": "2026-07-10T14:00:30Z",
                "signature": label.safe_summary,
                "dimensions": dict(label.dimensions),
                "evidenceReference": (
                    "loganalytics://query/listener-unavailable"
                    "?start=2026-07-10T14:00:00Z"
                ),
            },
            trusted_now=NOW,
        )
        router = DetectionRouter()
        routed = router.route(detection)
        duplicate = router.route(detection)
        self.assertEqual((routed.journal_state, duplicate.journal_state), (
            "recorded",
            "duplicate",
        ))
        self.assertTrue(
            critical_detection_target(
                detection,
                "2026-07-10T14:01:00Z",
            ).met
        )

        # PRD03: explicitly archive the query pointer before canonical incident
        # ingestion, reject unmatched suppression, and build the timeline.
        incident_event = _incident_from_log_detection(
            detection,
            tenancy_id=TENANCY,
            compartment_id=COMPARTMENT,
            producer="local.log-analytics",
            database_unique_name="orders",
            correlation_id=alarm.incident_correlation_key(),
            archived_payload_ref=REF_A,
            trusted_now=NOW,
        )
        candidate = SuppressionEvidence.from_dict(
            {
                "kind": "maintenance",
                "resourceId": RESOURCE,
                "component": "listener-a",
                "action": "listener-restart",
                "approved": True,
                "startsAt": "2026-07-10T13:55:00Z",
                "endsAt": "2026-07-10T14:05:00Z",
                "evidenceRef": REF_B,
                "changeId": "different-approved-change",
            }
        )
        suppression = evaluate_suppression(
            incident_event,
            candidate,
            trusted_now=NOW,
        )
        self.assertEqual(suppression.state, "not-suppressed")
        timeline = IncidentTimeline({"log-analytics": 60})
        timeline_result = timeline.ingest(incident_event, invocation_scope=_invocation_scope(incident_event))
        self.assertEqual(timeline_result.outcome, "accepted")

        # Complete the PRD01 incident-bound evidence bundle with monotonic
        # timestamps and immutable content addresses.
        bundle = EvidenceBundle.from_dict(
            {
                "schemaVersion": "1.0",
                "bundleId": f"eb/{timeline_result.incident_id}/1",
                "incidentId": timeline_result.incident_id,
                "correlationId": incident_event.correlation_id,
                "profileRef": target.profile_id,
                "profileDigest": profile_digest,
                "provenance": {
                    "collector": "local-e2e-collector",
                    "runId": "listener-run-1",
                    "region": target.region,
                    "target": "aiops-demo-db",
                    "compartmentId": COMPARTMENT,
                    "tenancyId": TENANCY,
                    "profileDigest": profile_digest,
                },
                "sourcePrecedence": ["dbm", "log-analytics"],
                "evidence": [
                    {
                        "source": "log-analytics",
                        "entityRef": RESOURCE,
                        "metricOrQuery": "listener-unavailable-v1",
                        "observedAt": "2026-07-10T14:00:00Z",
                        "collectedAt": "2026-07-10T14:00:10Z",
                        "ingestedAt": "2026-07-10T14:00:20Z",
                        "availableAt": "2026-07-10T14:00:30Z",
                        "freshness": "fresh",
                        "capability": "log-analytics",
                        "rawEvidenceRef": REF_A,
                    }
                ],
                "retention": {"expiresAt": "2026-10-10T14:00:00Z"},
                "assessment": {"state": "actionable", "conflicts": []},
            }
        )
        self.assertEqual(bundle.incident_id, timeline_result.incident_id)

        evidence_profile_payload = {
            "id": "listener-v1",
            "version": "1.0",
            "targetId": RESOURCE,
            "journey": "listener",
            "requirements": [
                {"source": "dbm", "classification": "required_current"},
                {
                    "source": "connection-probe",
                    "classification": "required_current",
                },
                {
                    "source": "ops-insights",
                    "classification": "optional_enrichment",
                },
            ],
        }
        evidence_profile = BoundEvidenceProfile.from_dict(
            evidence_profile_payload
        )
        evidence_profile_digest = "sha256:" + hashlib.sha256(
            canonicalize(evidence_profile_payload)
        ).hexdigest()
        runbook = DiagnosticRunbook.from_dict(
            {
                "id": "listener-diagnosis",
                "version": "1.0",
                "steps": [
                    {
                        "id": "dbm-health",
                        "adapter": "dbm-current-health",
                        "source": "dbm",
                        "required": True,
                        "timeoutSeconds": 30,
                        "retryClass": "none",
                        "requiredPermission": "dbm:health:read",
                        "outputSchema": "dbm-current-health/v1",
                        "idempotencyKeyTemplate": "${incidentId}|${bundleDigest}|dbm-health",
                    },
                    {
                        "id": "probe",
                        "adapter": "connection-probe",
                        "source": "connection-probe",
                        "required": True,
                        "timeoutSeconds": 15,
                        "retryClass": "none",
                        "requiredPermission": "probe:readonly",
                        "outputSchema": "connection-probe/v1",
                        "idempotencyKeyTemplate": "${incidentId}|${bundleDigest}|probe",
                    },
                    {
                        "id": "history",
                        "adapter": "ops-insights-enrichment",
                        "source": "ops-insights",
                        "required": False,
                        "timeoutSeconds": 30,
                        "retryClass": "none",
                        "requiredPermission": "ops-insights:read",
                        "outputSchema": "ops-insights-enrichment/v1",
                        "idempotencyKeyTemplate": "${incidentId}|${bundleDigest}|history",
                    },
                ],
            }
        )
        diagnosis = runbook.run(
            evidence_profile,
            {
                "dbm": {"freshness": "fresh", "evidenceRef": REF_A},
                "connection-probe": {
                    "freshness": "fresh",
                    "evidenceRef": REF_B,
                },
                "ops-insights": {"freshness": "missing"},
            },
            ledger=RunbookLedger(),
            incident_id=timeline_result.incident_id,
        )
        self.assertEqual(diagnosis.sufficiency.state, "sufficient")

        # PRD04: exact governed plan, exact signed grant, one-time gate, then
        # explicit dry-run verification/reconciliation. No Executor or OCI
        # mutation adapter is invoked.
        parameters = {
            "listenerId": "listener-a",
            "serviceName": "orders-service",
            "scope": "client",
            "maxAttempts": 1,
            "timeoutSeconds": 120,
        }
        governed = GovernedRemediationPlan.from_dict(
            {
                "schemaVersion": "1.0",
                "canonicalization": "RFC8785",
                "digestAlgorithm": "SHA-256",
                "incidentId": timeline_result.incident_id,
                "planId": "listener-plan-local-e2e",
                "requiredEvidenceProfile": evidence_profile.profile_id,
                "requiredEvidenceProfileDigest": evidence_profile_digest,
                "actionType": "restart_database_listener",
                "parameters": parameters,
                "target": {
                    "tenancyId": TENANCY,
                    "compartmentId": COMPARTMENT,
                    "resourceId": RESOURCE,
                    "resourceType": "database",
                },
                "preconditions": [
                    "listener_down",
                    "maintenance_suppression_cleared",
                    "resource_identity_verified",
                    "redundancy_verified",
                    "service_registration_captured",
                ],
                "expectedOutcome": "Listener probe succeeds.",
                "blastRadius": {"maxListeners": 1, "maxResources": 1},
                "retryLimit": 0,
                "compensation": "stop_and_escalate",
                "policyVersion": "listener-policy-v1",
                "evidenceRefs": [REF_A, REF_B],
                "issuedAt": "2026-07-10T14:01:00Z",
                "expiresAt": "2026-07-10T14:12:00Z",
            },
            trusted_now=NOW,
        )
        grant = sign_grant(
            {
                "incidentId": timeline_result.incident_id,
                "planDigest": governed.plan_digest,
                "requiredEvidenceProfile": evidence_profile.profile_id,
                "requiredEvidenceProfileDigest": evidence_profile_digest,
                "actionType": "restart_database_listener",
                "parameters": parameters,
                "targetResourceId": RESOURCE,
                "tenancyId": TENANCY,
                "compartmentId": COMPARTMENT,
                "policyVersion": "listener-policy-v1",
                "approverIdentity": "local-dba@example.invalid",
                "nonce": "listener-local-e2e-nonce",
                "issuedAt": "2026-07-10T14:01:00Z",
                "expiresAt": "2026-07-10T14:10:00Z",
                "executionGeneration": 1,
                "executorIdentity": "database-executor",
            },
            SECRET,
        )
        expected = {key: grant[key] for key in EXPECTED_FIELDS}
        capability = verify_and_consume_authorization(
            grant,
            SECRET,
            ReplayStore(),
            now=NOW,
            expected=expected,
            authorized_approvers={"local-dba@example.invalid"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        from oci_aiops_demo.governed_execution_policy import SignedGrantVerifier
        verifier = SignedGrantVerifier(secret=SECRET, expected=expected, authorized_approvers=frozenset({"local-dba@example.invalid"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        gate = ExecutionGate(
            {RESOURCE},
            {"database-executor"},
            verifier=verifier,
            store=ReplayStore(),
        )
        capability = grant
        gate_request = {
            "executorIdentity": capability["executorIdentity"], "actionType": capability["actionType"],
            "resourceId": capability["targetResourceId"], "tenancyId": capability["tenancyId"],
            "compartmentId": capability["compartmentId"], "executionGeneration": capability["executionGeneration"],
            "incidentId": capability["incidentId"], "planDigest": capability["planDigest"],
            "requiredEvidenceProfile": capability["requiredEvidenceProfile"], "requiredEvidenceProfileDigest": capability["requiredEvidenceProfileDigest"],
            "policyVersion": capability["policyVersion"], "nonce": capability["nonce"], "parametersDigest": capability["parametersDigest"],
            "approverIdentity": capability["approverIdentity"], "signingKeyId": capability["signingKeyId"],
            "parameters": dict(capability["parameters"]),
            "authorization": capability,
        }
        self.assertTrue(gate.authorize(gate_request).allowed)
        self.assertFalse(gate.authorize(gate_request).allowed)

        verification_plan = _verification_plan_from_governed(governed)
        execution = ExecutionResult(
            status="dry_run",
            dry_run=True,
            actions=["No mutation adapter was invoked."],
            details={"action_type": verification_plan.action_type},
        )
        verification = Verifier().verify(verification_plan, execution)
        self.assertFalse(verification.resolved)
        reconciliation = reconcile(
            receipt="not-executed",
            actual_state="unchanged",
            verification="unresolved",
            compensation="stop_and_escalate",
        )
        self.assertEqual(reconciliation.next_action, "ESCALATE")

        # PRD05: create one immutable candidate through an injected CAS backend
        # and a verifier-issued, exact, one-time create capability.
        problem_payload = _problem_candidate_from_recurrence(
            problem_id="problem-listener-local-e2e",
            current_incident_id=timeline_result.incident_id,
            prior_incident_id="incident:prior-listener-recurrence",
            resource_id=RESOURCE,
            service="orders",
            evidence_refs=[REF_A, REF_B],
            first_seen="2026-07-01T12:00:00Z",
            last_seen=incident_event.occurred_at,
            created_by="local-problem-curator",
        )
        create_authorizer = LocalCreateAuthorizer(
            allowed_creators={"local-problem-curator"}
        )
        create_capability = create_authorizer.issue(
            problem_id=problem_payload["problemId"],
            created_by=problem_payload["createdBy"],
            schema_version=problem_payload["schemaVersion"],
            record_version=problem_payload["recordVersion"],
            trusted_at=NOW,
            expires_at="2026-07-10T14:12:00Z",
        )
        repository = ProblemRecordRepository(backend=_AtomicProblemBackend())
        problem = repository.create(
            problem_payload,
            trusted_at=NOW,
            authorization=create_capability,
        )
        self.assertEqual(problem.status, "candidate")
        self.assertIn(
            timeline_result.incident_id,
            problem.data["linkedIncidentIds"],
        )
        self.assertEqual(len(repository.history(problem_payload["problemId"])), 1)


if __name__ == "__main__":
    unittest.main()
