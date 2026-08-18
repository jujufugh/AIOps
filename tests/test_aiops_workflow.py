from __future__ import annotations

import json
import unittest
from pathlib import Path

from oci_aiops_demo.evaluator import Evaluator
from oci_aiops_demo.models import AlarmPayload, RemediationPlan
from oci_aiops_demo.orchestrator import AIOpsOrchestrator


ROOT = Path(__file__).resolve().parents[1]


class AIOpsWorkflowTests(unittest.TestCase):
    def test_compute_alarm_runs_to_approval_gate(self) -> None:
        payload = json.loads((ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8"))

        result = AIOpsOrchestrator(dry_run=True).run(payload)

        self.assertEqual(result.detection.classification, "compute_saturation")
        self.assertEqual(result.plan.action_type, "scale_compute_pool")
        self.assertTrue(result.evaluation.requires_human)
        self.assertEqual(result.execution.status, "awaiting_approval")
        self.assertFalse(result.verification.resolved)
        self.assertIn("AI-Ops-", result.report.incident_id)

    def test_database_alarm_uses_read_only_diagnostics(self) -> None:
        payload = json.loads((ROOT / "samples/alarms/database_latency.json").read_text(encoding="utf-8"))

        result = AIOpsOrchestrator(dry_run=True).run(payload)

        self.assertEqual(result.detection.classification, "database_response_time")
        self.assertEqual(result.plan.action_type, "collect_database_diagnostics")
        self.assertFalse(result.evaluation.requires_human)
        self.assertEqual(result.execution.status, "dry_run")
        self.assertTrue(all(action.startswith("Would execute") for action in result.execution.actions))
        self.assertFalse(result.verification.resolved)

    def test_non_firing_alarm_is_not_remediated(self) -> None:
        payload = json.loads((ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8"))
        payload["type"] = "FIRING_TO_OK"

        result = AIOpsOrchestrator(dry_run=True).run(payload)

        self.assertEqual(result.detection.classification, "non_actionable_alarm_state")
        self.assertEqual(result.plan.action_type, "collect_diagnostics")

    def test_alarm_payload_normalizes_query_metric_name(self) -> None:
        alarm = AlarmPayload.from_dict({"type": "OK_TO_FIRING", "title": "CPU", "query": "CpuUtilization[1m].mean() > 85"})

        self.assertEqual(alarm.metric_name, "CpuUtilization")
        self.assertTrue(alarm.is_firing())

    def test_evaluator_blocks_low_confidence_plan(self) -> None:
        payload = json.loads((ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8"))
        result = AIOpsOrchestrator(dry_run=True).run(payload)
        low_confidence_detection = result.detection.__class__(
            classification=result.detection.classification,
            severity=result.detection.severity,
            confidence=0.2,
            rationale=result.detection.rationale,
            evidence=result.detection.evidence,
        )
        plan = RemediationPlan(
            action_id="test",
            action_type="collect_diagnostics",
            risk_level="low",
            requires_approval=False,
            summary="test",
            steps=["collect"],
            expected_outcome="evidence",
            blast_radius="read-only",
        )

        decision = Evaluator().evaluate(low_confidence_detection, plan)

        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED")
        self.assertFalse(decision.requires_human)


if __name__ == "__main__":
    unittest.main()
