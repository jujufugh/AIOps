from __future__ import annotations

import unittest

from oci_aiops_demo.incident_event_contract import IncidentEvent


TRUSTED_NOW = "2026-07-21T12:02:00Z"


class IncidentEventContractTests(unittest.TestCase):
    def payload(self) -> dict[str, object]:
        return {"schemaVersion":"1.1","eventId":"delivery-1","correlationId":"incident-1","idempotencyKey":"stable-key","occurredAt":"2026-07-21T12:00:00Z","ingestedAt":"2026-07-21T12:01:00Z","tenancyId":"ocid1.tenancy.oc1..local-fixture","producer":"local.fixture.monitoring","source":"monitoring","sourceQueryOrRule":"alarm-v1","resource":{"id":"ocid-resource","type":"database","compartmentId":"ocid-compartment"},"databaseIdentity":{"dbUniqueName":"orders"},"signalType":"availability","severity":"critical","signature":"database unavailable","dimensions":{"database":"orders"},"state":"firing","payloadRef":"object://evidence/sha256:" + ("0" * 64)}

    def test_v11_event_preserves_typed_identity_timestamps_and_safe_reference(self) -> None:
        event = IncidentEvent.from_dict(self.payload(), trusted_now=TRUSTED_NOW)
        self.assertEqual(event.state, "firing")
        self.assertNotEqual(event.occurred_at, event.ingested_at)
        self.assertEqual(event.resource["id"], "ocid-resource")
        self.assertEqual(event.database_identity["dbUniqueName"], "orders")
        self.assertEqual(event.source_query_or_rule, "alarm-v1")
        self.assertEqual(event.to_dict()["payloadRef"], "object://evidence/sha256:" + ("0" * 64))

    def test_supported_major_preserves_unknown_optional_fields_and_marks_unknown_domains_unsupported(self) -> None:
        payload = self.payload()
        payload["source"] = "future-provider"
        payload["newOptionalField"] = {"safe": "value"}
        event = IncidentEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
        self.assertFalse(event.source_supported)
        self.assertEqual(event.extra["newOptionalField"], {"safe": "value"})
        self.assertEqual(event.to_dict()["newOptionalField"], {"safe": "value"})

    def test_typed_identity_dimensions_and_optional_context_are_validated(self) -> None:
        payload = self.payload()
        payload["traceContext"] = {"traceId": "trace-1"}
        payload["maintenanceContext"] = {"state": "not-suppressed"}
        payload["dimensions"] = {f"d{index}": str(index) for index in range(12)}
        event = IncidentEvent.from_dict(payload, trusted_now=TRUSTED_NOW)
        self.assertEqual(event.trace_context["traceId"], "trace-1")
        self.assertEqual(event.maintenance_context["state"], "not-suppressed")

        for field, value in (("state", ""), ("dimensions", {"x": "v" * 161}), ("dimensions", {f"d{index}": "x" for index in range(13)})):
            invalid = self.payload(); invalid[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError): IncidentEvent.from_dict(invalid, trusted_now=TRUSTED_NOW)

    def test_raw_secret_and_unsupported_major_are_rejected(self) -> None:
        for field, value in (("rawBody", "secret"), ("accessToken", "secret"), ("schemaVersion", "2.0")):
            payload = self.payload(); payload[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError): IncidentEvent.from_dict(payload, trusted_now=TRUSTED_NOW)


if __name__ == "__main__": unittest.main()
