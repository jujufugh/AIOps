"""Local PRD02 collection-health contract tests."""

from __future__ import annotations

import unittest

from oci_aiops_demo.collection_health import CollectionHealthSnapshot


class CollectionHealthTests(unittest.TestCase):
    def source(self, **overrides: object) -> CollectionHealthSnapshot:
        values = {
            "deployment": "exadb-d-east", "sourceFamily": "database",
            "sourceId": "DBAlertLogSource",
            "entityId": "ocid1.database.oc1.iad.health",
            "expectedFreshnessSeconds": 300, "latestObservedEventAt": "2026-07-21T12:04:00Z",
            "latestSuccessfulUploadAt": "2026-07-21T12:04:00Z", "logCollectionUploadDataSize": 42,
            "logCollectionUploadFailureCount": 0, "scheduledTaskSucceeded": True, "parserHealthy": True,
            "evidenceRef": "object://evidence/sha256:" + "a" * 64,
        }
        return CollectionHealthSnapshot.from_dict({**values, **overrides})

    def test_required_source_staleness_is_inconclusive_but_optional_gap_remains_visible(self) -> None:
        stale = self.source(latestObservedEventAt="2026-07-21T11:55:00Z")
        health = stale.detector_health("2026-07-21T12:05:00Z", required=True)
        self.assertFalse(health["requiredCollectionFresh"])
        self.assertEqual(stale.state_at("2026-07-21T12:05:00Z"), "stale")

        optional = stale.detector_health("2026-07-21T12:05:00Z", required=False)
        self.assertTrue(optional["requiredCollectionFresh"])
        self.assertEqual(optional["optionalSourceState"], "stale")

        optional_failed = self.source(scheduledTaskSucceeded=False, parserHealthy=False).detector_health(
            "2026-07-21T12:05:00Z", required=False,
        )
        self.assertTrue(optional_failed["scheduledTaskSucceeded"])
        self.assertTrue(optional_failed["parserHealthy"])

    def test_health_exposes_the_required_collection_metrics_and_failure_states(self) -> None:
        failed = self.source(logCollectionUploadFailureCount=2, scheduledTaskSucceeded=False, parserHealthy=False)
        dashboard = failed.dashboard_row("2026-07-21T12:05:00Z")
        self.assertEqual(dashboard["logCollectionUploadDataSize"], 42)
        self.assertEqual(dashboard["logCollectionUploadFailureCount"], 2)
        self.assertEqual(dashboard["scheduledTaskStatus"], "failed")
        health = failed.detector_health("2026-07-21T12:05:00Z", required=True)
        self.assertFalse(health["scheduledTaskSucceeded"])
        self.assertFalse(health["parserHealthy"])

    def test_rejects_negative_metrics_missing_timezone_and_invalid_health_booleans(self) -> None:
        for override in (
            {"logCollectionUploadDataSize": -1},
            {"latestObservedEventAt": "2026-07-21T12:04:00"},
            {"scheduledTaskSucceeded": "yes"},
        ):
            with self.subTest(override=override):
                with self.assertRaises(ValueError):
                    self.source(**override)

    def test_future_collection_timestamps_are_not_fresh_evidence(self) -> None:
        future = self.source(latestObservedEventAt="2026-07-21T12:06:00Z")
        self.assertEqual(future.state_at("2026-07-21T12:05:00Z"), "invalid_timestamp")


if __name__ == "__main__":
    unittest.main()
