"""Local PRD02 bounded evidence-query request contracts."""

from __future__ import annotations

import unittest

from oci_aiops_demo.log_analytics_evidence_query import LogAnalyticsEvidenceQuery
from oci_aiops_demo.log_detection_event import LogDetectionEvent


TRUSTED_NOW = "2026-07-21T12:02:00Z"


def event(reference: str = "loganalytics://query/fatal-db?workRequest=abc") -> LogDetectionEvent:
    return LogDetectionEvent.from_dict(
        {"schemaVersion": "1.0", "entity": {"id": "db-a", "type": "database"},
         "source": "DBAlertLogSource", "ruleOrQuery": {"id": "fatal", "version": "1.0"},
         "eventTime": "2026-07-21T12:00:00Z", "ingestTime": "2026-07-21T12:01:00Z",
         "signature": "masked fatal error", "dimensions": {"severity": "critical"},
         "evidenceReference": reference},
        trusted_now=TRUSTED_NOW,
    )


class LogAnalyticsEvidenceQueryTests(unittest.TestCase):
    def test_request_is_pointer_only_and_bounded_to_entity_source_rule_and_time_window(self) -> None:
        request = LogAnalyticsEvidenceQuery.from_event(
            event(), start_at="2026-07-21T11:56:00Z", end_at="2026-07-21T12:06:00Z",
        )
        payload = request.to_dict()
        self.assertEqual(payload["entityId"], "db-a")
        self.assertEqual(payload["source"], "DBAlertLogSource")
        self.assertEqual(payload["ruleId"], "fatal")
        self.assertEqual(payload["windowStart"], "2026-07-21T11:56:00Z")
        self.assertNotIn("body", str(payload).lower())
        self.assertNotIn("masked fatal error", str(payload))

    def test_rejects_uncontrolled_reference_or_unbounded_time_range(self) -> None:
        with self.assertRaises(ValueError):
            LogAnalyticsEvidenceQuery.from_event(
                event("https://untrusted.example/query"), start_at="2026-07-21T11:56:00Z", end_at="2026-07-21T12:06:00Z",
            )
        with self.assertRaises(ValueError):
            LogAnalyticsEvidenceQuery.from_event(
                event(), start_at="2026-07-21T00:00:00Z", end_at="2026-07-21T12:06:00Z",
            )


if __name__ == "__main__":
    unittest.main()
