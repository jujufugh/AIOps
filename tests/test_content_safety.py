"""RED contracts for recursive content safety at normalized-event boundaries.

These tests intentionally cover direct constructors as well as provider-facing
``from_dict``/``from_collected`` paths.  Pointer-only event records may retain
benign prose, but must never retain credential-shaped literals or raw
diagnostic material in serialized output.
"""

from __future__ import annotations

import json
import unittest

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


LOG_SECRET = "log-c06-unique-secret"
INCIDENT_SECRET = "incident-c06-unique-secret"
TRUSTED_NOW = "2026-07-30T12:02:00Z"


def log_payload() -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "entity": {"id": "entity-c06", "type": "database"},
        "source": "DBAlertLogSource",
        "ruleOrQuery": {"id": "fatal-db-error", "version": "1.0"},
        "eventTime": "2026-07-30T12:00:00Z",
        "ingestTime": "2026-07-30T12:01:00Z",
        "signature": "ORA-00600 deterministic fatal database error",
        "dimensions": {"severity": "critical", "environment": "production"},
        "evidenceReference": "object://evidence/sha256:" + ("a" * 64),
        "parser": {"id": "oracle-db-alert", "version": "1.0"},
    }


def incident_payload() -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "eventId": "event-c06",
        "correlationId": "corr-c06",
        "idempotencyKey": "idem-c06",
        "occurredAt": "2026-07-30T12:00:00Z",
        "ingestedAt": "2026-07-30T12:01:00Z",
        "tenancyId": "ocid1.tenancy.oc1..local-fixture",
        "producer": "local.fixture.monitoring",
        "source": "monitoring",
        "sourceQueryOrRule": "CpuUtilization[1m].mean() > 85",
        "resource": {"id": "resource-c06", "type": "instance", "compartmentId": "compartment-c06"},
        "databaseIdentity": {"dbUniqueName": "orders-c06"},
        "signalType": "performance",
        "severity": "critical",
        "signature": "CPU threshold exceeded",
        "dimensions": {"environment": "production", "service": "orders"},
        "state": "firing",
        "payloadRef": "object://evidence/sha256:" + ("b" * 64),
        "traceContext": {"traceId": "trace-c06"},
        "maintenanceContext": {"windowId": "window-c06"},
        "operatorNote": "pointer-only metadata",
    }


class LogDetectionContentSafetyREDTests(unittest.TestCase):
    def test_from_dict_redacts_signature_dimensions_and_supported_major_extras(self) -> None:
        payload = log_payload()
        payload["signature"] = (
            f"fatal password={LOG_SECRET} "
            f"Bearer {LOG_SECRET}-bearer "
            f"https://alice:{LOG_SECRET}@logs.example.invalid/path?token={LOG_SECRET}"
        )
        payload["dimensions"] = {
            "severity": "critical",
            "context": f"diagnostic token={LOG_SECRET} and https://bob:{LOG_SECRET}@host/x?api_key={LOG_SECRET}",
        }
        payload["operatorNote"] = {
            "safePointer": f"investigate; secret={LOG_SECRET}",
            "nested": [f"-----BEGIN PRIVATE KEY-----\n{LOG_SECRET}\n-----END PRIVATE KEY-----"],
        }

        event = LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
        encoded = json.dumps(event.to_dict(), sort_keys=True)

        self.assertNotIn(LOG_SECRET, encoded)
        self.assertIn("[REDACTED]", encoded)
        self.assertIn("safePointer", encoded)
        self.assertNotIn("rawBody", encoded)

    def test_from_collected_redacts_recursive_payload_and_preserves_only_pointers(self) -> None:
        payload = log_payload()
        payload["collectorContext"] = {
            "nested": {"diagnostic": f"password={LOG_SECRET}"},
            "sourcePointer": "loganalytics://query/work-request-placeholder",
        }
        event = LogDetectionEvent.from_collected(
            payload,
            signature=f"ORA-01017 password={LOG_SECRET}; Bearer {LOG_SECRET}-bearer",
            dimensions={
                "severity": "critical",
                "url": f"https://alice:{LOG_SECRET}@logs.example.invalid/x?token={LOG_SECRET}",
                "pem": f"-----BEGIN RSA PRIVATE KEY-----\n{LOG_SECRET}\n-----END RSA PRIVATE KEY-----",
            },
            trusted_now=TRUSTED_NOW,
        )
        encoded = json.dumps(event.to_dict(), sort_keys=True)
        self.assertNotIn(LOG_SECRET, encoded)
        self.assertIn("sourcePointer", encoded)
        self.assertNotIn("raw", encoded.lower())

    def test_direct_log_constructor_cannot_bypass_content_safety(self) -> None:
        base = log_payload()
        with self.assertRaises(ValueError):
            LogDetectionEvent(
                schema_version="1.0",
                entity=base["entity"],  # type: ignore[arg-type]
                source="DBAlertLogSource",
                rule_or_query=base["ruleOrQuery"],  # type: ignore[arg-type]
                event_time=base["eventTime"],  # type: ignore[arg-type]
                ingest_time=base["ingestTime"],  # type: ignore[arg-type]
                signature=f"password={LOG_SECRET}",
                dimensions={"context": f"token={LOG_SECRET}"},
                evidence_reference=base["evidenceReference"],  # type: ignore[arg-type]
                extra={"note": f"secret={LOG_SECRET}"},
            )

    def test_unsafe_log_raw_field_rejection_does_not_echo_secret(self) -> None:
        payload = log_payload()
        payload["rawBody"] = f"password={LOG_SECRET}"
        with self.assertRaises(ValueError) as raised:
            LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
        self.assertNotIn(LOG_SECRET, str(raised.exception))


class IncidentContentSafetyREDTests(unittest.TestCase):
    def test_incident_pointer_fields_and_supported_major_extras_are_sanitized(self) -> None:
        payload = incident_payload()
        payload["sourceQueryOrRule"] = f"rule context password={INCIDENT_SECRET}"
        payload["signature"] = (
            f"degraded https://alice:{INCIDENT_SECRET}@db.example.invalid/x?token={INCIDENT_SECRET} "
            f"Bearer {INCIDENT_SECRET}-bearer"
        )
        payload["resource"] = {
            "id": f"resource-{INCIDENT_SECRET}",
            "type": "instance",
            "compartmentId": "compartment-c06",
        }
        payload["databaseIdentity"] = {"dbUniqueName": f"orders-{INCIDENT_SECRET}"}
        payload["dimensions"] = {"context": f"api_key={INCIDENT_SECRET}"}
        payload["traceContext"] = {"traceId": "trace-c06", "detail": f"secret={INCIDENT_SECRET}"}
        payload["maintenanceContext"] = {"windowId": "window-c06", "note": f"token={INCIDENT_SECRET}"}
        payload["operatorNote"] = {"nested": [f"diagnostic content={INCIDENT_SECRET}"]}

        event = IncidentEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
        encoded = json.dumps(event.to_dict(), sort_keys=True)
        self.assertNotIn(INCIDENT_SECRET, encoded)
        self.assertIn("[REDACTED]", encoded)
        self.assertNotIn("raw body", encoded.lower())

    def test_direct_incident_constructor_cannot_bypass_content_safety(self) -> None:
        base = incident_payload()
        with self.assertRaises(TypeError):
            IncidentEvent(
                schema_version="1.0",
                event_id="event-c06",
                correlation_id="corr-c06",
                idempotency_key="idem-c06",
                occurred_at=base["occurredAt"],  # type: ignore[arg-type]
                ingested_at=base["ingestedAt"],  # type: ignore[arg-type]
                tenancy_id=base["tenancyId"],  # type: ignore[arg-type]
                producer=base["producer"],  # type: ignore[arg-type]
                source="monitoring",
                source_query_or_rule="safe rule",
                resource=base["resource"],  # type: ignore[arg-type]
                database_identity=base["databaseIdentity"],  # type: ignore[arg-type]
                signal_type="performance",
                severity="critical",
                signature=f"password={INCIDENT_SECRET}",
                dimensions={"context": f"token={INCIDENT_SECRET}"},
                state="firing",
                payload_ref=base["payloadRef"],  # type: ignore[arg-type]
                trace_context={"traceId": "trace-c06"},
                maintenance_context={},
                extra={},
            )

    def test_unsafe_incident_raw_or_body_fields_are_rejected_without_echo(self) -> None:
        for key in ("rawBody", "traceFile", "sqlText"):
            payload = incident_payload()
            payload[key] = f"private diagnostic password={INCIDENT_SECRET}"
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as raised:
                    IncidentEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
                self.assertNotIn(INCIDENT_SECRET, str(raised.exception))


class CompactPersistenceContentSafetyTests(unittest.TestCase):
    def test_compact_result_never_persists_raw_or_embedded_credentials(self) -> None:
        result = WorkflowResult(
            alarm=AlarmPayload(
                alarm_id="alarm-c06",
                alarm_type="OK_TO_FIRING",
                title=f"CPU alert https://alice:{LOG_SECRET}@host.invalid/x?token={LOG_SECRET}",
                severity="CRITICAL",
                compartment_id="compartment-c06",
                namespace="oci_computeagent",
                metric_name="CpuUtilization",
                dimensions={"context": f"password={LOG_SECRET}"},
                raw={"rawBody": f"Bearer {LOG_SECRET}-bearer"},
                message=f"diagnostic password={LOG_SECRET}",
            ),
            detection=Detection("database", "critical", 0.9, "pointer-only", []),
            plan=RemediationPlan("action-c06", "NOOP", "LOW", False, "dry run", [], "none", "none"),
            evaluation=EvaluationDecision("REJECTED", True, ["safe"]),
            execution=ExecutionResult("NOT_EXECUTED", True, []),
            verification=VerificationResult(False, 0.0, [], []),
            report=IncidentReport(
                "incident-c06",
                "2026-07-30T12:01:00Z",
                "title",
                f"summary token={LOG_SECRET}",
                "pointer-only",
                "none",
                "none",
            ),
        )
        encoded = json.dumps(_compact_result(result).to_dict(), sort_keys=True)
        self.assertNotIn(LOG_SECRET, encoded)
        self.assertNotIn("rawBody", encoded)


if __name__ == "__main__":
    unittest.main()
