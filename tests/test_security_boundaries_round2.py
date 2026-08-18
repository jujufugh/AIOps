"""RED contracts for the remaining cross-boundary security findings.

This file deliberately contains tests only.  The production implementation is
expected to fail these contracts until suppression and problem-record
authorizations are verifier-issued, and until one shared content-safety policy
covers every serialized path.
"""
from __future__ import annotations

import io
import importlib.util
import json
import logging
import os
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from oci_aiops_demo import incident_suppression as suppression
from oci_aiops_demo import problem_record as problem_module
from oci_aiops_demo import governed_remediation_plan as plan_module
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.log_detection_event import LogDetectionEvent
from oci_aiops_demo.models import (
    AlarmPayload,
    Detection,
    EvaluationDecision,
    ExecutionResult,
    IncidentReport,
    RemediationPlan,
    VerificationResult,
    WorkflowResult,
)
from oci_aiops_demo.state import _compact_result


NOW = datetime(2026, 7, 30, 12, 2, tzinfo=timezone.utc)
CANARY = "SECURITY-ROUND2-CANARY-7f9c"
REF = "object://evidence/sha256:" + ("a" * 64)


def _load_function_module():
    """Load the hyphenated OCI Function directory without installing it."""
    fdk_module = types.ModuleType("fdk")
    class _Response:
        def __init__(self, _ctx, *, response_data: str, headers=None, status_code: int = 200):
            self.response_data = response_data
            self.headers = headers or {}
            self.status_code = status_code
    fdk_module.response = types.SimpleNamespace(Response=_Response)
    sys.modules["fdk"] = fdk_module
    path = Path(__file__).resolve().parents[1] / "functions/aiops-agent/func.py"
    spec = importlib.util.spec_from_file_location("security_round2_function", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _incident() -> IncidentEvent:
    return IncidentEvent.from_dict(
        {
            "schemaVersion": "1.0",
            "eventId": "event-r2",
            "correlationId": "corr-r2",
            "idempotencyKey": "idem-r2",
            "occurredAt": "2026-07-30T12:00:00Z",
            "ingestedAt": "2026-07-30T12:01:00Z",
            "tenancyId": "tenant-r2",
            "producer": "local-fixture",
            "source": "monitoring",
            "sourceQueryOrRule": "cpu-threshold-v1",
            "resource": {"id": "ocid-db-r2", "type": "database", "compartmentId": "ocid-comp-r2"},
            "databaseIdentity": {"dbUniqueName": "orders-r2"},
            "signalType": "performance",
            "severity": "critical",
            "signature": "CPU threshold exceeded",
            "dimensions": {
                "component": "listener-a",
                "action": "listener-restart",
                "changeId": "change-r2",
            },
            "state": "firing",
            "payloadRef": REF,
        },
        trusted_now=NOW,
    )


def _plan_payload() -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "canonicalization": "RFC8785",
        "digestAlgorithm": "SHA-256",
        "incidentId": "inc-r2",
        "planId": "plan-r2",
        "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + ("b" * 64),
        "actionType": "restart_database_listener",
        "parameters": {"listenerId": "listener-a", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120},
        "target": {
            "tenancyId": "ocid1.tenancy.oc1..tenant",
            "compartmentId": "ocid1.compartment.oc1..compartment",
            "resourceId": "ocid1.database.oc1..target",
            "resourceType": "database",
        },
        "preconditions": [
            "listener_down",
            "maintenance_suppression_cleared",
            "resource_identity_verified",
            "redundancy_verified",
            "service_registration_captured",
        ],
        "expectedOutcome": "listener probe succeeds",
        "blastRadius": {"maxListeners": 1, "maxResources": 1},
        "retryLimit": 0,
        "compensation": "stop_and_escalate",
        "policyVersion": "policy-r2",
        "evidenceRefs": [REF],
        "issuedAt": "2026-07-30T12:00:00Z",
        "expiresAt": "2026-07-30T12:10:00Z",
    }


def _problem_payload() -> dict[str, object]:
    return {
        "schemaVersion": "1.1",
        "problemId": "problem-r2",
        "recordVersion": 1,
        "status": "candidate",
        "title": "Recurring bounded latency",
        "resourceScope": {"databaseId": "db-r2"},
        "service": "orders",
        "recurrenceSignature": "orders/latency/plan-change",
        "recurrenceSignatureVersion": "r2",
        "impact": {"class": "performance", "affectedServices": ["orders"]},
        "firstSeen": "2026-07-01T00:00:00Z",
        "lastSeen": "2026-07-29T00:00:00Z",
        "linkedIncidentIds": ["incident-1", "incident-2"],
        "evidenceRefs": [REF],
        "causalHypothesis": "A plan transition increased latency.",
        "causalConfidence": {"level": "medium", "score": 0.68, "basis": [REF]},
        "counterevidence": [],
        "knownError": {"isKnown": False, "reference": None},
        "remediationRecommendations": ["Review the plan transition."],
        "preventionRecommendations": ["Add a bounded regression check."],
        "owner": "dba-team",
        "slo": {"target": "bounded latency", "dueAt": "2026-08-01T00:00:00Z"},
        "reviewDueAt": "2026-07-31T00:00:00Z",
        "scheduledChangeRefs": [],
        "verification": {"status": "pending", "window": None, "evidenceRefs": []},
        "createdBy": "system",
        "reviewedBy": None,
        "approvedAt": None,
        "policyVersions": {"correlation": "r2", "redaction": "r1"},
    }


class SuppressionAuthorizationREDTests(unittest.TestCase):
    def test_raw_approved_mapping_and_self_asserted_audit_reference_never_suppress(self) -> None:
        candidate = {
            "kind": "maintenance",
            "resourceId": "ocid-db-r2",
            "component": "listener-a",
            "action": "listener-restart",
            "approved": True,
            "startsAt": "2026-07-30T11:55:00Z",
            "endsAt": "2026-07-30T12:05:00Z",
            "evidenceRef": "audit://change/change-r2",
            "changeId": "change-r2",
        }
        parsed = suppression.SuppressionEvidence.from_dict(candidate)
        self.assertNotEqual(suppression.evaluate_suppression(_incident(), parsed).state, "suppressed")

    def test_suppression_exposes_an_opaque_verifier_issued_expiring_one_time_capability(self) -> None:
        verifier = getattr(suppression, "verify_suppression_authorization", None)
        self.assertTrue(callable(verifier), "suppression requires an injected verifier seam")
        capability_type = getattr(suppression, "VerifiedSuppressionAuthorization", None)
        self.assertIsNotNone(capability_type, "suppression capability type is required")
        self.assertFalse(isinstance({}, capability_type))
        # The exact scope must include every field that can affect suppression.
        expected = {
            "tenancyId": "tenant-r2", "compartmentId": "comp-r2", "resourceId": "ocid-db-r2",
            "component": "listener-a", "action": "listener-restart", "changeId": "change-r2",
            "startsAt": "2026-07-30T11:55:00Z", "endsAt": "2026-07-30T12:05:00Z",
            "issuer": "change-authority-r2", "keyId": "key-r2", "policyVersion": "policy-r2",
            "evidenceRef": REF,
        }
        with self.assertRaises((TypeError, ValueError, PermissionError)):
            verifier(expected, trusted_now=NOW)


class ProblemCreateAuthorizationREDTests(unittest.TestCase):
    class Backend:
        def __init__(self) -> None:
            self.values: dict[str, list[dict[str, object]]] = {}

        def read_versions(self, problem_id: str) -> list[dict[str, object]]:
            return list(self.values.get(problem_id, []))

        def create_if_absent(self, problem_id: str, record: dict[str, object]) -> bool:
            if problem_id in self.values:
                return False
            self.values[problem_id] = [dict(record)]
            return True

        def compare_and_append(self, problem_id: str, version: int, record: dict[str, object]) -> bool:
            rows = self.values.get(problem_id, [])
            if not rows or rows[-1].get("recordVersion") != version:
                return False
            rows.append(dict(record))
            return True

    def test_caller_authorized_actor_system_and_raw_capabilities_cannot_create(self) -> None:
        repo = problem_module.ProblemRecordRepository(backend=self.Backend())
        with self.assertRaises((PermissionError, TypeError, ValueError)):
            repo.create(_problem_payload(), trusted_at="2026-07-30T12:00:00Z", authorized_actor="system")
        for raw in ("system", {"actor": "system"}, {"verified": True}, True):
            with self.subTest(raw=raw):
                with self.assertRaises((PermissionError, TypeError, ValueError)):
                    repo.create(_problem_payload(), trusted_at="2026-07-30T12:00:00Z", authorized_actor=raw)  # type: ignore[arg-type]

    def test_create_requires_injected_verifier_capability_bound_to_id_time_schema_and_one_time_use(self) -> None:
        signature = __import__("inspect").signature(problem_module.ProblemRecordRepository.create)
        self.assertIn("authorization", signature.parameters)
        verifier = getattr(problem_module, "LocalCreateAuthorizer", None)
        self.assertIsNotNone(verifier, "problem creation requires a verifier-issued capability seam")


class SharedContentSafetyREDTests(unittest.TestCase):
    def assert_no_canary(self, callback) -> None:
        try:
            value = callback()
        except Exception as exc:  # rejection is acceptable, secret echo is not
            self.assertNotIn(CANARY, str(exc))
            return
        encoded = json.dumps(value, sort_keys=True, default=str)
        self.assertNotIn(CANARY, encoded)

    def corpus(self) -> tuple[str, ...]:
        return (
            f"jdbc:oracle:thin:scott/{CANARY}@db.example.invalid:1521/ORCL",
            f"postgresql://scott:{CANARY}@db.example.invalid/orders",
            f"oracle://scott:{CANARY}@db.example.invalid/service",
            f"passphrase={CANARY}",
            f"auth-token {CANARY}",
            f"Authorization: Bearer {CANARY}",
            f"authorization={CANARY}",
            f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ{CANARY}" + ".signature",
            f"-----BEGIN PRIVATE KEY-----\n{CANARY}\n-----END PRIVATE KEY-----",
            f"customer-note={CANARY}",
        )

    def test_alarm_signal_text_and_serializer_cover_all_credential_shapes(self) -> None:
        for value in self.corpus():
            payload = {
                "id": "alarm-r2", "type": "OK_TO_FIRING", "title": value,
                "severity": "CRITICAL", "compartmentId": "comp-r2", "namespace": "oci",
                "metricName": "CpuUtilization", "message": value,
                "dimensions": {"context": value}, "raw": {"customerNote": value},
            }
            self.assert_no_canary(lambda payload=payload: AlarmPayload.from_dict(payload).to_dict(include_raw=True))
            self.assert_no_canary(lambda payload=payload: AlarmPayload.from_dict(payload).signal_text())

    def test_pointer_events_plan_and_problem_record_cover_shared_content_safety(self) -> None:
        for value in self.corpus():
            log = {
                "schemaVersion": "1.0", "entity": {"id": "e-r2", "type": "database"},
                "source": "DBAlertLogSource", "ruleOrQuery": {"id": "r2", "version": "1.0"},
                "eventTime": "2026-07-30T12:00:00Z", "ingestTime": "2026-07-30T12:01:00Z",
                "signature": value, "dimensions": {"context": value}, "evidenceReference": REF,
            }
            self.assert_no_canary(lambda log=log: LogDetectionEvent.from_dict(log).to_dict())
            incident = {
                "schemaVersion": "1.0", "eventId": "e-r2", "correlationId": "c-r2", "idempotencyKey": "i-r2",
                "occurredAt": "2026-07-30T12:00:00Z", "ingestedAt": "2026-07-30T12:01:00Z", "source": "monitoring",
                "tenancyId": "tenant-r2", "producer": "local-fixture",
                "sourceQueryOrRule": value, "resource": {"id": "r-r2", "type": "database", "compartmentId": "c-r2"},
                "databaseIdentity": {"dbUniqueName": "db-r2"}, "signalType": "performance", "severity": "critical",
                "signature": value, "dimensions": {"context": value}, "state": "firing", "payloadRef": REF,
            }
            self.assert_no_canary(lambda incident=incident: IncidentEvent.from_dict(incident, trusted_now=NOW).to_dict())
            plan = _plan_payload(); plan["expectedOutcome"] = value; plan["preconditions"] = [value]
            self.assert_no_canary(lambda plan=plan: plan_module.GovernedRemediationPlan.from_dict(plan, trusted_now=NOW).to_dict())
            record = _problem_payload(); record["title"] = value; record["causalHypothesis"] = value
            self.assert_no_canary(lambda record=record: problem_module.ProblemRecord.from_dict(record, trusted_now=NOW).to_dict())

    def test_compact_replay_result_and_function_response_are_sanitized(self) -> None:
        result = WorkflowResult(
            alarm=AlarmPayload("a-r2", "OK_TO_FIRING", f"note {CANARY}", "CRITICAL", "comp-r2", "oci", "Cpu", {"x": CANARY}, {"note": CANARY}, message=CANARY),
            detection=Detection("database", "critical", 0.9, CANARY, []),
            plan=RemediationPlan("p-r2", "NOOP", "LOW", False, CANARY, [CANARY], CANARY, "none"),
            evaluation=EvaluationDecision("REJECTED", True, [CANARY]),
            execution=ExecutionResult("NOT_EXECUTED", True, [CANARY], {"detail": CANARY}),
            verification=VerificationResult(False, 0.0, [CANARY], [CANARY]),
            report=IncidentReport("inc-r2", "2026-07-30T12:00:00Z", "incident", CANARY, CANARY, CANARY, CANARY),
        )
        self.assert_no_canary(lambda: _compact_result(result).to_dict(include_raw=True))
        func = _load_function_module()
        self.assert_no_canary(lambda: func._response(None, {"message": CANARY, "detail": f"password={CANARY}"}))


class FunctionLoggingREDTests(unittest.TestCase):
    def test_top_level_exception_path_uses_bounded_safe_logging(self) -> None:
        func = _load_function_module()

        handler = logging.StreamHandler()
        stream = __import__("io").StringIO()
        handler.setStream(stream)
        func.logger.addHandler(handler)
        try:
            with mock.patch.dict(os.environ, {
                "OCI_AI_OPS_DRY_RUN": "true", "OCI_AI_OPS_TRUST_MODE": "local-only",
                "OCI_AI_OPS_TRUSTED_NOW": "2026-07-30T12:02:00Z",
                "OCI_AI_OPS_LOCAL_TENANT_ID": "tenant-r2",
                "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": "comp-r2",
                "OCI_AI_OPS_ALLOWED_COMPARTMENT_ID": "comp-r2",
                "OCI_AI_OPS_LOCAL_PRODUCER": "local-fixture",
            }, clear=False), mock.patch.object(func, "_extract_events", return_value=([{}], False)), \
                    mock.patch.object(func, "validate_event_payload"), \
                    mock.patch.object(func.AIOpsOrchestrator, "run_with_status", side_effect=RuntimeError(f"payload {CANARY}")), \
                    mock.patch.object(func.logger, "exception") as logger_exception:
                response = func.handler(None, io.BytesIO(b"{}"))
            self.assertEqual(response.status_code, 500)
            self.assertNotIn(CANARY, stream.getvalue())
            logger_exception.assert_not_called()
        finally:
            func.logger.removeHandler(handler)


if __name__ == "__main__":
    unittest.main()
