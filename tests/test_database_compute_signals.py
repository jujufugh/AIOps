from __future__ import annotations

import unittest

from oci_aiops_demo.models import (
    AlarmPayload,
    ExecutionResult,
    RemediationPlan,
    TelemetryCheck,
    VerificationEvidence,
)
from oci_aiops_demo.orchestrator import AIOpsOrchestrator
from oci_aiops_demo.verifier import Verifier


def database_service_event(event_name: str, *, event_id: str = "db-event-1") -> dict:
    return {
        "cloudEventsVersion": "0.1",
        "eventType": "com.oraclecloud.databaseservice.database.critical",
        "eventID": event_id,
        "eventTime": "2026-07-10T14:00:00Z",
        "source": "Database",
        "data": {
            "compartmentId": "ocid1.compartment.oc1..demo",
            "resourceId": "ocid1.database.oc1.iad.demo",
            "resourceName": "aiops-demo-db",
            "additionalDetails": {
                "eventName": event_name,
                "severity": "CRITICAL",
                "message": f"Database service event {event_name}",
            },
        },
    }


def firing_signal(title: str, *, metric_name: str = "") -> dict:
    return {
        "id": f"signal-{title.lower().replace(' ', '-')}",
        "type": "OK_TO_FIRING",
        "title": title,
        "severity": "CRITICAL",
        "namespace": "oracle_aiops_demo",
        "metricName": metric_name,
        "dimensions": {
            "resourceId": "ocid1.database.oc1.iad.demo",
            "resourceDisplayName": "aiops-demo-db",
        },
    }


class DatabaseAndComputeSignalTests(unittest.TestCase):
    def test_database_service_event_normalization_is_stable(self) -> None:
        payload = database_service_event("HEALTH.DB_CLUSTER.CDB.ARCHIVER_HANG")

        first = AlarmPayload.from_dict(payload)
        second = AlarmPayload.from_dict(payload)

        self.assertEqual(first.event_name, "HEALTH.DB_CLUSTER.CDB.ARCHIVER_HANG")
        self.assertEqual(first.event_id, "db-event-1")
        self.assertEqual(first.resource_id, "ocid1.database.oc1.iad.demo")
        self.assertEqual(first.compartment_id, "ocid1.compartment.oc1..demo")
        self.assertEqual(first.idempotency_key, second.idempotency_key)
        self.assertTrue(first.is_firing())

        result = AIOpsOrchestrator(dry_run=True).run(payload)
        self.assertEqual(result.detection.evidence[0].source, "OCI Database Service Events")
        self.assertEqual(result.detection.evidence[0].attributes["resource"], "aiops-demo-db")

    def test_cleared_database_event_correlates_to_original_incident(self) -> None:
        down = database_service_event(
            "AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN",
            event_id="listener-down-1",
        )
        cleared = database_service_event(
            "AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN_CLEARED",
            event_id="listener-cleared-1",
        )
        cleared["eventType"] = "com.oraclecloud.databaseservice.database.information"
        cleared["data"]["additionalDetails"]["severity"] = "INFO"

        alarm = AlarmPayload.from_dict(cleared)
        down_result = AIOpsOrchestrator(dry_run=True).run(down)
        cleared_result = AIOpsOrchestrator(dry_run=True).run(cleared)

        self.assertFalse(alarm.is_firing())
        self.assertEqual(cleared_result.detection.classification, "database_recovery_signal")
        self.assertEqual(cleared_result.plan.action_type, "verify_database_recovery")
        self.assertEqual(down_result.report.incident_id, cleared_result.report.incident_id)

    def test_critical_database_service_events_have_bounded_plans(self) -> None:
        cases = {
            "AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN": (
                "database_listener_down",
                "restart_database_listener",
            ),
            "AVAILABILITY.DB_CLUSTER.SCAN_LISTENER.DOWN": (
                "database_listener_down",
                "restart_database_listener",
            ),
            "AVAILABILITY.DB_GUEST.CDB_INSTANCE.DOWN": (
                "database_instance_crash",
                "recover_database_instance",
            ),
            "HEALTH.DB_CLUSTER.CDB.ARCHIVER_HANG": (
                "database_archiver_hang",
                "remediate_archiver_hang",
            ),
            "HEALTH.DB_CLUSTER.CDB.DATABASE_HANG": (
                "database_hang",
                "database_hang_recovery",
            ),
        }

        for event_name, (classification, action_type) in cases.items():
            with self.subTest(event_name=event_name):
                result = AIOpsOrchestrator(dry_run=True).run(database_service_event(event_name))

                self.assertEqual(result.detection.classification, classification)
                self.assertEqual(result.plan.action_type, action_type)
                self.assertTrue(result.evaluation.requires_human)
                self.assertEqual(result.execution.status, "awaiting_approval")
                self.assertFalse(result.verification.resolved)

    def test_database_internal_errors_are_diagnostics_only(self) -> None:
        for error in ("ORA-00600", "ORA-07445"):
            with self.subTest(error=error):
                result = AIOpsOrchestrator(dry_run=True).run(
                    firing_signal(f"Critical database error {error}")
                )

                self.assertEqual(result.detection.classification, "database_internal_error")
                self.assertEqual(
                    result.plan.action_type,
                    "collect_database_incident_diagnostics",
                )
                self.assertFalse(result.evaluation.requires_human)
                self.assertFalse(result.verification.resolved)

    def test_listener_connection_issue_is_distinct_from_listener_down(self) -> None:
        result = AIOpsOrchestrator(dry_run=True).run(
            firing_signal("Application connection failure ORA-12514")
        )

        self.assertEqual(
            result.detection.classification,
            "database_listener_connection_failure",
        )
        self.assertEqual(
            result.plan.action_type,
            "collect_database_listener_diagnostics",
        )
        self.assertFalse(result.evaluation.requires_human)

    def test_database_performance_signal_classification(self) -> None:
        cases = {
            "buffer busy waits above baseline": "database_buffer_contention",
            "free buffer waits above baseline": "database_buffer_contention",
            "session limit utilization critical ORA-00018": "database_capacity_limit",
            "process limit utilization critical ORA-00020": "database_capacity_limit",
            "enq: TX - row lock contention": "database_enqueue_contention",
            "enq: TM - contention": "database_enqueue_contention",
            "db file sequential read latency": "database_io_pressure",
            "db file scattered read latency": "database_io_pressure",
        }

        for title, classification in cases.items():
            with self.subTest(title=title):
                result = AIOpsOrchestrator(dry_run=True).run(firing_signal(title))

                self.assertEqual(result.detection.classification, classification)
                self.assertIn(
                    result.plan.action_type,
                    {
                        "collect_database_wait_diagnostics",
                        "collect_database_capacity_diagnostics",
                        "collect_database_io_diagnostics",
                    },
                )
                self.assertFalse(result.evaluation.requires_human)
                self.assertFalse(result.verification.resolved)

    def test_structured_wait_dimension_drives_detection_without_title_keyword(self) -> None:
        payload = firing_signal("Database workload anomaly", metric_name="DatabaseWaitTime")
        payload["dimensions"]["waitEvent"] = "enq: TX - row lock contention"

        result = AIOpsOrchestrator(dry_run=True).run(payload)

        self.assertEqual(result.detection.classification, "database_enqueue_contention")

    def test_compute_memory_signal_requires_approval(self) -> None:
        payload = firing_signal("Compute memory utilization critical", metric_name="MemoryUtilization")
        payload["namespace"] = "oci_computeagent"

        result = AIOpsOrchestrator(dry_run=True).run(payload)

        self.assertEqual(result.detection.classification, "memory_pressure")
        self.assertEqual(result.plan.action_type, "restart_stateless_service")
        self.assertTrue(result.evaluation.requires_human)
        self.assertFalse(result.verification.resolved)

    def test_security_signal_is_not_hidden_by_generic_error_wording(self) -> None:
        result = AIOpsOrchestrator(dry_run=True).run(
            firing_signal("Cloud Guard security error detected")
        )

        self.assertEqual(result.detection.classification, "security_anomaly")
        self.assertEqual(result.plan.action_type, "security_containment_review")
        self.assertTrue(result.evaluation.requires_human)

    def test_verifier_requires_observed_healthy_state(self) -> None:
        plan = RemediationPlan(
            action_id="test-action",
            action_type="scale_compute_pool",
            risk_level="medium",
            requires_approval=True,
            summary="Scale within policy.",
            steps=["Scale."],
            expected_outcome="Telemetry returns to target.",
            blast_radius="One stateless pool.",
        )
        unverified = ExecutionResult(
            status="executed",
            dry_run=False,
            actions=["Scale request accepted."],
        )
        caller_claimed_healthy = ExecutionResult(
            status="executed",
            dry_run=False,
            actions=["Scale request accepted."],
            details={"post_action_state": "healthy"},
        )

        class HealthyComputeTelemetry:
            def observe(self, _plan, _execution) -> VerificationEvidence:
                return VerificationEvidence(
                    observed_at="2026-07-10T18:00:00Z",
                    stabilization_window_seconds=300,
                    checks=[
                        TelemetryCheck("resource_utilization", "OCI Monitoring", True),
                        TelemetryCheck("application_latency", "OCI APM", True),
                        TelemetryCheck("transaction_success", "OCI APM", True),
                    ],
                )

        self.assertFalse(Verifier().verify(plan, unverified).resolved)
        self.assertFalse(Verifier().verify(plan, caller_claimed_healthy).resolved)
        self.assertFalse(
            Verifier(telemetry_provider=HealthyComputeTelemetry())
            .verify(plan, caller_claimed_healthy)
            .resolved
        )

    def test_verifier_rejects_partial_failed_and_short_window_evidence(self) -> None:
        plan = RemediationPlan(
            action_id="test-action",
            action_type="scale_compute_pool",
            risk_level="medium",
            requires_approval=True,
            summary="Scale within policy.",
            steps=["Scale."],
            expected_outcome="Telemetry returns to target.",
            blast_radius="One stateless pool.",
        )
        execution = ExecutionResult(status="executed", dry_run=False, actions=["accepted"])
        evidence_cases = [
            VerificationEvidence(
                observed_at="2026-07-10T18:00:00Z",
                stabilization_window_seconds=300,
                checks=[TelemetryCheck("resource_utilization", "OCI Monitoring", True)],
            ),
            VerificationEvidence(
                observed_at="2026-07-10T18:00:00Z",
                stabilization_window_seconds=300,
                checks=[
                    TelemetryCheck("resource_utilization", "OCI Monitoring", True),
                    TelemetryCheck("application_latency", "OCI APM", False),
                    TelemetryCheck("transaction_success", "OCI APM", True),
                ],
            ),
            VerificationEvidence(
                observed_at="2026-07-10T18:00:00Z",
                stabilization_window_seconds=30,
                checks=[
                    TelemetryCheck("resource_utilization", "OCI Monitoring", True),
                    TelemetryCheck("application_latency", "OCI APM", True),
                    TelemetryCheck("transaction_success", "OCI APM", True),
                ],
            ),
        ]

        for evidence in evidence_cases:
            with self.subTest(evidence=evidence):
                provider = type(
                    "TelemetryProvider",
                    (),
                    {"observe": lambda self, _plan, _execution, value=evidence: value},
                )()
                self.assertFalse(
                    Verifier(telemetry_provider=provider).verify(plan, execution).resolved
                )


if __name__ == "__main__":
    unittest.main()
