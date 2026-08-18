from __future__ import annotations

import unittest

from oci_aiops_demo.detection_routing import DetectionRouter, critical_detection_target
from oci_aiops_demo.log_detection_event import LogDetectionEvent


TRUSTED_NOW = "2026-07-21T12:02:00Z"


def event(reference: str = "loganalytics://query/window-1200-1205") -> LogDetectionEvent:
    return LogDetectionEvent.from_dict(
        {"schemaVersion":"1.0","entity":{"id":"db-a","type":"database"},"source":"DBAlertLogSource","ruleOrQuery":{"id":"fatal","version":"1.0"},"eventTime":"2026-07-21T12:00:00Z","ingestTime":"2026-07-21T12:01:00Z","signature":"masked fatal error","dimensions":{"severity":"critical"},"evidenceReference":reference},
        trusted_now=TRUSTED_NOW,
    )


class DetectionRoutingTests(unittest.TestCase):
    def test_metric_alarm_journal_and_notification_fanout_are_idempotent_and_pointer_only(self) -> None:
        router = DetectionRouter()
        first = router.route(event())
        duplicate = router.route(event())
        self.assertTrue(first.metric_emitted)
        self.assertTrue(first.alarm_created)
        self.assertEqual(first.journal_state, "recorded")
        self.assertEqual(first.notification_state, "queued")
        self.assertEqual(duplicate.journal_state, "duplicate")
        self.assertEqual(len(router.journal), 1)
        self.assertNotIn("raw", str(router.journal[0]).lower())

    def test_streaming_and_notification_failures_are_explicit_and_do_not_create_duplicate_events(self) -> None:
        router = DetectionRouter()
        stream_down = router.route(event(), dependencies={"streamingAvailable": False, "notificationsAvailable": False})
        self.assertTrue(stream_down.metric_emitted)
        self.assertTrue(stream_down.alarm_created)
        self.assertEqual(stream_down.journal_state, "retry_pending")
        self.assertEqual(stream_down.notification_state, "degraded")
        self.assertEqual(len(router.journal), 0)

        retried = router.route(event(), dependencies={"notificationsAvailable": False})
        duplicate = router.route(event())
        self.assertEqual(retried.journal_state, "recorded")
        self.assertEqual(retried.notification_state, "degraded")
        self.assertEqual(duplicate.journal_state, "duplicate")
        self.assertEqual(len(router.journal), 1)

    def test_required_routing_dependency_type_is_boolean(self) -> None:
        with self.assertRaises(ValueError):
            DetectionRouter().route(event(), dependencies={"streamingAvailable": "yes"})

    def test_idempotency_is_scoped_to_the_controlled_evidence_window(self) -> None:
        router = DetectionRouter()
        router.route(event("loganalytics://query/window-a"))
        later_window = router.route(event("loganalytics://query/window-b"))
        self.assertEqual(later_window.journal_state, "recorded")
        self.assertEqual(len(router.journal), 2)

    def test_critical_detection_target_uses_log_analytics_ingest_time_not_event_time(self) -> None:
        within_target = critical_detection_target(event(), "2026-07-21T12:05:59Z")
        self.assertTrue(within_target.met)
        self.assertEqual(within_target.elapsed_seconds, 299)

        late = critical_detection_target(event(), "2026-07-21T12:06:01Z")
        self.assertFalse(late.met)
        fractional_late = critical_detection_target(event(), "2026-07-21T12:06:00.001Z")
        self.assertFalse(fractional_late.met)
        with self.assertRaises(ValueError):
            critical_detection_target(event(), "2026-07-21T12:00:30Z")


if __name__ == "__main__":
    unittest.main()
