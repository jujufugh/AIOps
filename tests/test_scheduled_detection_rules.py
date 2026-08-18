"""RED local contracts for PRD02 five-minute saved-search rules."""

from __future__ import annotations

import unittest

from oci_aiops_demo.scheduled_detection_rules import (
    ScheduledDetectionRule,
    describe_rule,
    evaluation_window,
    evaluate_absence,
    evaluate_scheduled,
)
from tests.scheduled_fixtures import (
    scheduled_inputs,
)

COMPLETE_HEALTH = {
    "requiredCollectionFresh": True,
    "scheduledTaskSucceeded": True,
    "parserHealthy": True,
}
TRUSTED_NOW = "2026-07-21T12:06:00Z"


class ScheduledDetectionRuleTests(unittest.TestCase):
    def rule(self) -> ScheduledDetectionRule:
        return ScheduledDetectionRule.from_dict(
            {"id": "listener-flapping", "version": "1.0", "kind": "flapping", "frequencySeconds": 300,
             "lateArrivalAllowanceSeconds": 120, "overlapSeconds": 60, "threshold": 3}
        )

    def test_rule_requires_five_minute_frequency_supported_kind_and_measured_window_inputs(self) -> None:
        self.assertEqual(self.rule().frequency_seconds, 300)
        for field, value in (("frequencySeconds", 60), ("kind", "unknown"), ("lateArrivalAllowanceSeconds", -1)):
            data = {"id": "listener-flapping", "version": "1.0", "kind": "flapping", "frequencySeconds": 300,
                    "lateArrivalAllowanceSeconds": 120, "overlapSeconds": 60, "threshold": 3}
            data[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    ScheduledDetectionRule.from_dict(data)

    def test_window_includes_delay_allowance_and_overlap_for_boundary_record(self) -> None:
        start, end = evaluation_window(self.rule(), "2026-07-21T12:05:00Z")
        self.assertEqual(end, "2026-07-21T12:05:00Z")
        self.assertEqual(start, "2026-07-21T11:57:00Z")

    def test_absence_detector_is_inconclusive_when_required_collection_health_is_stale(self) -> None:
        result = evaluate_absence(self.rule(), observed_count=0, required_collection_fresh=False)
        self.assertEqual(result.state, "inconclusive")
        self.assertFalse(result.triggered)

        legacy = evaluate_absence(
            self.rule(),
            observed_count=0,
            required_collection_fresh=True,
            trusted_now=TRUSTED_NOW,
        )
        self.assertEqual(legacy.state, "inconclusive")
        self.assertFalse(legacy.triggered)

    def test_each_supported_rule_type_has_deterministic_logic_and_handles_boundary_records(self) -> None:
        evaluated_at = "2026-07-21T12:05:00Z"
        base = {
            "id": "scheduled-rule", "version": "1.0", "frequencySeconds": 300,
            "lateArrivalAllowanceSeconds": 120, "overlapSeconds": 60, "threshold": 2,
        }
        cases = {
            "rate": [
                {"eventTime": "2026-07-21T11:57:00Z", "ingestTime": "2026-07-21T12:00:00Z"},
                {"eventTime": "2026-07-21T12:01:00Z", "ingestTime": "2026-07-21T12:01:00Z"},
            ],
            "sequence": [
                {"eventTime": "2026-07-21T11:57:00Z", "ingestTime": "2026-07-21T12:00:00Z", "sequenceIndex": 1},
                {"eventTime": "2026-07-21T12:01:00Z", "ingestTime": "2026-07-21T12:01:00Z", "sequenceIndex": 2},
            ],
            "flapping": [
                {"eventTime": "2026-07-21T11:57:00Z", "ingestTime": "2026-07-21T12:00:00Z", "state": "up"},
                {"eventTime": "2026-07-21T12:01:00Z", "ingestTime": "2026-07-21T12:01:00Z", "state": "down"},
                {"eventTime": "2026-07-21T12:02:00Z", "ingestTime": "2026-07-21T12:02:00Z", "state": "up"},
            ],
            "absence": [],
            "recurrence": [
                {"eventTime": "2026-07-21T11:57:00Z", "ingestTime": "2026-07-21T12:00:00Z", "signature": "ORA-00600"},
                {"eventTime": "2026-07-21T12:01:00Z", "ingestTime": "2026-07-21T12:01:00Z", "signature": "ORA-00600"},
            ],
        }
        for kind, observations in cases.items():
            with self.subTest(kind=kind):
                rule = ScheduledDetectionRule.from_dict({**base, "kind": kind})
                result = evaluate_scheduled(
                    rule,
                    evaluated_at=evaluated_at,
                    **scheduled_inputs(
                        rule,
                        observations=observations,
                        health=COMPLETE_HEALTH,
                        evaluated_at=evaluated_at,
                        trusted_now=TRUSTED_NOW,
                    ),
                )
                self.assertTrue(result.triggered)
                self.assertIn(kind, describe_rule(rule))
                self.assertEqual(result.window_start, "2026-07-21T11:57:00Z")

    def test_scheduled_timeout_or_required_health_gap_is_inconclusive_not_negative(self) -> None:
        rule = ScheduledDetectionRule.from_dict(
            {"id": "absent", "version": "1.0", "kind": "absence", "frequencySeconds": 300,
             "lateArrivalAllowanceSeconds": 60, "overlapSeconds": 60, "threshold": 1}
        )
        for health in ({"requiredCollectionFresh": False}, {"scheduledTaskSucceeded": False}, {"parserHealthy": False}):
            with self.subTest(health=health):
                result = evaluate_scheduled(
                    rule,
                    evaluated_at="2026-07-21T12:05:00Z",
                    **scheduled_inputs(
                        rule,
                        observations=[],
                        health=health,
                        evaluated_at="2026-07-21T12:05:00Z",
                        trusted_now=TRUSTED_NOW,
                    ),
                )
                self.assertEqual(result.state, "inconclusive")
                self.assertFalse(result.triggered)


if __name__ == "__main__":
    unittest.main()
