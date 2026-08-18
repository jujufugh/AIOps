"""RED contracts for PRD02 LogDetectionEvent v1.0."""

from __future__ import annotations

import unittest

from oci_aiops_demo.log_detection_event import LogDetectionEvent


TRUSTED_NOW = "2026-07-21T12:02:00Z"


def valid_payload() -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "entity": {"id": "entity-placeholder", "type": "database", "vmCluster": "cluster-a"},
        "source": "DBAlertLogSource",
        "ruleOrQuery": {"id": "fatal-db-error", "version": "1.0"},
        "eventTime": "2026-07-21T12:00:00Z",
        "ingestTime": "2026-07-21T12:01:00Z",
        "signature": "ORA-00600 deterministic fatal database error",
        "dimensions": {"severity": "critical", "environment": "production", "database": "orders"},
        "evidenceReference": "loganalytics://query/work-request-placeholder?start=2026-07-21T12:00:00Z",
        "parser": {"id": "oracle-db-alert", "version": "1.0"},
        "maskPolicy": {"id": "database-secrets", "version": "1.0"},
        "logGroup": "production-database",
        "retentionPolicy": "90d",
        "expectedFreshnessSeconds": 300,
        "collectionHealth": {"upload": "healthy"},
    }


class LogDetectionEventTests(unittest.TestCase):
    def test_v1_event_serializes_required_pointer_only_fields(self) -> None:
        event = LogDetectionEvent.from_dict(valid_payload(), trusted_now=TRUSTED_NOW)
        data = event.to_dict()

        self.assertEqual(data["schemaVersion"], "1.0")
        self.assertEqual(data["eventTime"], "2026-07-21T12:00:00Z")
        self.assertNotEqual(data["eventTime"], data["ingestTime"])
        self.assertIn("evidenceReference", data)
        self.assertNotIn("rawBody", data)

    def test_supported_major_preserves_unknown_optional_field_but_rejects_new_major(self) -> None:
        payload = valid_payload()
        payload["futureOptional"] = {"safe": "metadata"}
        self.assertEqual(LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW).to_dict()["futureOptional"], {"safe": "metadata"})

        payload["schemaVersion"] = "2.0"
        with self.assertRaises(ValueError):
            LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)

    def test_required_fields_and_timezone_separated_timestamps_are_enforced(self) -> None:
        for field in ("entity", "source", "ruleOrQuery", "eventTime", "ingestTime", "signature", "dimensions", "evidenceReference"):
            payload = valid_payload()
            payload.pop(field)
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)

        payload = valid_payload()
        payload["eventTime"] = "2026-07-21T12:00:00"
        with self.assertRaises(ValueError):
            LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)

    def test_raw_bodies_and_secret_bearing_fields_are_rejected_recursively(self) -> None:
        for key in ("rawBody", "accessToken", "authorizationHeader", "privateKey", "sessionCookie"):
            payload = valid_payload()
            payload["dimensions"]["nested"] = {key: "forbidden-value"}  # type: ignore[index]
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    LogDetectionEvent.from_dict(payload, trusted_now=TRUSTED_NOW)

    def test_collected_record_is_masked_before_event_creation_and_dimensions_are_bounded(self) -> None:
        event = LogDetectionEvent.from_collected(
            valid_payload(),
            signature="ORA-01017 password=super-secret token=abc123",
            dimensions={"severity": "critical", "user": "royce", "password": "super-secret", "freeform": "x" * 512},
            trusted_now=TRUSTED_NOW,
        )
        data = event.to_dict()

        self.assertNotIn("super-secret", data["signature"])
        self.assertNotIn("abc123", data["signature"])
        self.assertNotIn("password", data["dimensions"])
        self.assertLessEqual(len(data["dimensions"]), 8)
        self.assertTrue(all(len(str(value)) <= 160 for value in data["dimensions"].values()))


if __name__ == "__main__":
    unittest.main()
