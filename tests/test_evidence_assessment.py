"""RED contract tests for PRD01-T03 evidence assessment.

The public API exercised here intentionally lives in the not-yet-implemented
``oci_aiops_demo.evidence_assessment`` module.  Fixtures are deterministic and
contain no raw log bodies, live OCIDs, credentials, or OCI calls.
"""

from __future__ import annotations

import unittest

from oci_aiops_demo.evidence_assessment import (
    assess_evidence_freshness,
    assess_log_analytics_source,
    deduplicate_events,
    enforce_operational_policy,
    resolve_source_precedence,
)


NOW = "2026-07-20T12:00:00Z"


class EvidenceAssessmentTests(unittest.TestCase):
    def log_source(self, **overrides: object) -> dict[str, object]:
        source: dict[str, object] = {
            "source": "database-alerts",
            "entity": "db-entity-placeholder",
            "parser": "oracle-database-parser",
            "deploymentCoverage": True,
            "collectionStatus": "collected",
            "observedAt": "2026-07-20T11:59:30Z",
            "availableAt": "2026-07-20T11:59:45Z",
            "searchWindowMinutes": 5,
            "resultCount": 2,
        }
        source.update(overrides)
        return source

    def test_log_analytics_eligibility_requires_source_entity_parser_and_deployment(self) -> None:
        assessment = assess_log_analytics_source(self.log_source(), now=NOW)
        self.assertTrue(assessment["eligible"])
        self.assertEqual(assessment["source"], "database-alerts")
        self.assertEqual(assessment["entity"], "db-entity-placeholder")
        self.assertEqual(assessment["parser"], "oracle-database-parser")

        for missing in ("source", "entity", "parser"):
            payload = self.log_source()
            payload.pop(missing)
            with self.subTest(missing=missing):
                self.assertFalse(assess_log_analytics_source(payload, now=NOW)["eligible"])

        for coverage in (False, None):
            with self.subTest(deploymentCoverage=coverage):
                assessment = assess_log_analytics_source(
                    self.log_source(deploymentCoverage=coverage), now=NOW
                )
                self.assertFalse(assessment["eligible"])

    def test_log_analytics_distinguishes_skipped_late_and_genuine_zero_results(self) -> None:
        skipped = assess_log_analytics_source(
            self.log_source(collectionStatus="skipped", resultCount=0), now=NOW
        )
        self.assertEqual(skipped["resultState"], "skipped_collection")
        self.assertNotEqual(skipped["resultState"], "zero_results")

        late = assess_log_analytics_source(
            self.log_source(
                availableAt="2026-07-20T11:55:30Z",
                observedAt="2026-07-20T11:54:30Z",
                resultCount=1,
            ),
            now=NOW,
        )
        self.assertEqual(late["freshness"], "late")
        self.assertTrue(late["overlappingWindow"])

        zero = assess_log_analytics_source(
            self.log_source(resultCount=0), now=NOW
        )
        self.assertEqual(zero["resultState"], "zero_results")
        self.assertNotEqual(zero["resultState"], "skipped_collection")

    def test_ineligible_sources_include_unknown_late_invalid_future_and_unverified(self) -> None:
        variants = (
            {"collectionStatus": "skipped"},
            {"availableAt": "2026-07-20T10:00:00Z"},
            {"availableAt": "not-a-timestamp"},
            {"observedAt": "2026-07-20T13:00:00Z", "availableAt": "2026-07-20T13:00:01Z"},
            {"verificationStatus": "unverified"},
        )
        for overrides in variants:
            assessment = assess_log_analytics_source(self.log_source(**overrides), now=NOW)
            with self.subTest(overrides=overrides):
                self.assertFalse(assessment["eligible"])

    def test_source_specific_timestamps_and_freshness_are_required(self) -> None:
        for source in ("dbm", "database-events", "log-analytics", "topology", "ops-insights", "sql-insights", "awr", "addm"):
            result = assess_evidence_freshness(
                required=[{"source": source, "observedAt": "2026-07-20T11:59:00Z", "availableAt": "2026-07-20T11:59:10Z", "freshness": "fresh"}],
                now=NOW,
            )
            with self.subTest(source=source):
                self.assertEqual(result["state"], "conclusive")
        for freshness in ("skipped", "unknown", "late", "invalid", "future", "unverified"):
            result = assess_evidence_freshness(required=[{"source": "dbm", "freshness": freshness}], now=NOW)
            with self.subTest(freshness=freshness):
                self.assertEqual(result["state"], "inconclusive")

    def test_stale_or_missing_required_telemetry_is_inconclusive_optional_gap_non_blocking(self) -> None:
        result = assess_evidence_freshness(
            required=[{"source": "dbm", "freshness": "stale"}],
            optional=[{"source": "awr", "freshness": "missing"}],
            now=NOW,
        )
        self.assertEqual(result["state"], "inconclusive")
        self.assertIn("dbm", result["blockingGaps"])
        self.assertIn("awr", result["optionalGaps"])
        self.assertFalse(result["optionalGapsBlockDecision"])

    def test_precedence_retains_conflicting_observations_without_silent_reconciliation(self) -> None:
        observations = [
            {"source": "awr", "kind": "health", "value": "healthy", "observedAt": NOW},
            {"source": "topology", "kind": "identity", "value": "db-1", "observedAt": NOW},
            {"source": "log-analytics", "kind": "signature", "value": "ORA-placeholder", "observedAt": NOW},
            {"source": "database-events", "kind": "health", "value": "outage", "observedAt": NOW},
            {"source": "dbm", "kind": "health", "value": "degraded", "observedAt": NOW},
        ]
        resolved = resolve_source_precedence(observations)
        self.assertEqual(
            resolved["order"],
            ["dbm", "database-events", "log-analytics", "topology", "awr"],
        )
        self.assertEqual(len(resolved["conflicts"]), 1)
        self.assertEqual(resolved["conflicts"][0]["kind"], "health")
        self.assertEqual({item["source"] for item in resolved["conflicts"][0]["observations"]}, {"dbm", "database-events"})

    def test_precedence_is_kind_aware_topology_wins_identity_and_caller_cannot_promote_sources(self) -> None:
        observations = [
            {"source": "dbm", "kind": "identity", "value": "wrong-db", "observedAt": NOW},
            {"source": "topology", "kind": "identity", "value": "authoritative-db", "observedAt": NOW},
            {"source": "events", "kind": "health", "value": "outage", "observedAt": NOW},
            {"source": "log-analytics", "kind": "health", "value": "degraded", "observedAt": NOW},
            {"source": "ops-insights", "kind": "forecast", "value": "high", "observedAt": NOW},
            {"source": "sql-insights", "kind": "history", "value": "slow", "observedAt": NOW},
            {"source": "awr", "kind": "history", "value": "normal", "observedAt": NOW},
            {"source": "addm", "kind": "diagnosis", "value": "review", "observedAt": NOW},
        ]
        resolved = resolve_source_precedence(observations)
        identity = [item for item in resolved["observations"] if item.get("kind") == "identity"]
        self.assertEqual(identity[0]["source"], "topology")
        self.assertEqual({item["source"] for item in resolved["conflicts"][0]["observations"]}, {"dbm", "topology"})
        self.assertNotEqual(resolved["order"][0], "events")

    def test_deduplication_is_idempotent_across_tenant_and_hostile_identity_values(self) -> None:
        events = [
            {"tenant": "tenant-a", "source": "dbm", "resource": "db-1", "window": "w", "eventId": "same"},
            {"tenant": "tenant-b", "source": "dbm", "resource": "db-1", "window": "w", "eventId": "same"},
            {"tenant": "tenant-a", "source": "dbm", "resource": "db-1\n hostile", "window": "w", "eventId": "hostile"},
            {"tenant": "tenant-a", "source": "dbm", "resource": "db-1\n hostile", "window": "w", "eventId": "hostile"},
        ]
        result = deduplicate_events(events)
        self.assertEqual(result["uniqueEvents"], 3)
        self.assertEqual(deduplicate_events(events)["executionCount"], result["executionCount"])

    def test_operational_policy_enforces_alarm_interval_retention_and_stabilization(self) -> None:
        accepted = enforce_operational_policy(
            {"dbmAlarmIntervalMinutes": 5, "dbmRetentionDays": 90, "stabilizationMinutes": 5}
        )
        self.assertTrue(accepted["valid"])
        for field, value in (
            ("dbmAlarmIntervalMinutes", 4),
            ("dbmRetentionDays", 89),
            ("stabilizationMinutes", 4),
        ):
            with self.subTest(field=field):
                policy = {"dbmAlarmIntervalMinutes": 5, "dbmRetentionDays": 90, "stabilizationMinutes": 5}
                policy[field] = value
                self.assertFalse(enforce_operational_policy(policy)["valid"])

    def test_duplicate_and_late_events_are_idempotent_and_do_not_repeat_execution(self) -> None:
        events = [
            {"source": "dbm", "resource": "db-1", "window": "2026-07-20T12:00Z", "eventId": "e-1", "late": False},
            {"source": "dbm", "resource": "db-1", "window": "2026-07-20T12:00Z", "eventId": "e-1", "late": False},
            {"source": "dbm", "resource": "db-1", "window": "2026-07-20T12:00Z", "eventId": "e-2", "late": True},
        ]
        result = deduplicate_events(events)
        self.assertEqual(result["uniqueEvents"], 2)
        self.assertEqual(result["executionCount"], 1)
        self.assertEqual(result["lateEvents"], 1)


if __name__ == "__main__":
    unittest.main()
