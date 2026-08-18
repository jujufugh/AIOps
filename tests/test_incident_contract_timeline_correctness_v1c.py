"""RED regressions for reopened PRD03 event, timeline, and runbook contracts.

These tests deliberately exercise public local-only interfaces.  They do not
call OCI, mutate resources, or rely on deployment state.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import unittest

from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_timeline import (
    AuthenticatedInvocationScope,
    IncidentTimeline,
)


NOW = "2026-07-31T12:00:00Z"


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _event(
    *,
    event_id: str,
    source: str = "monitoring",
    producer: str = "adapter-monitoring",
    schema_version: str = "1.1",
    tenancy_id: str = "tenant-a",
    compartment_id: str = "comp-a",
    resource_id: str = "ocid1.database.oc1..orders",
    correlation_id: str = "corr-orders-listener",
    idempotency_key: str | None = None,
    occurred_at: str = "2026-07-31T11:59:00Z",
    ingested_at: str = "2026-07-31T12:00:00Z",
) -> IncidentEvent:
    payload: dict[str, object] = {
        "schemaVersion": schema_version,
        "eventId": event_id,
        "correlationId": correlation_id,
        "idempotencyKey": idempotency_key or "delivery-" + event_id,
        "occurredAt": occurred_at,
        "ingestedAt": ingested_at,
        "tenancyId": tenancy_id,
        "producer": producer,
        "source": source,
        "sourceQueryOrRule": "listener-v1",
        "resource": {
            "id": resource_id,
            "type": "database",
            "compartmentId": compartment_id,
        },
        "databaseIdentity": {"dbUniqueName": "ORDERS"},
        "signalType": "availability",
        "severity": "critical",
        "traceContext": {},
        "signature": "listener unavailable",
        "dimensions": {
            "component": "listener",
            "listener": "listener-catalog-001",
            "service": "orders",
        },
        "state": "firing",
        "payloadRef": "object://evidence/sha256:" + (event_id.encode().hex() * 64)[:64],
    }
    if schema_version == "1.0":
        # Preserve the original architecture v1.0 base envelope.  Database
        # diagnosis and authenticated producer fields are additive v1.1 data.
        for field in (
            "ingestedAt",
            "tenancyId",
            "producer",
            "sourceQueryOrRule",
            "databaseIdentity",
            "signature",
            "dimensions",
            "state",
        ):
            payload.pop(field)
    return IncidentEvent.from_dict(payload, trusted_now=NOW)


def _scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=event.tenancy_id,
        producer=event.producer,
        resource_id=event.resource["id"],
        compartment_id=event.resource["compartmentId"],
        source=event.source,
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        idempotency_key=event.idempotency_key,
        payload_ref=event.payload_ref,
        trusted_now=NOW,
        provider_delivery_id=f"delivery-{event.idempotency_key}",
    )


def _event_order_key(event: IncidentEvent) -> tuple[str, str, str]:
    return (
        event.occurred_at,
        event.ingested_at,
        _digest(IncidentEvent.to_dict(event)),
    )


def _timeline_order_and_digest(record) -> tuple[tuple[str, ...], str]:
    ordered = sorted(record.events, key=_event_order_key)
    serialized = [IncidentEvent.to_dict(event) for event in ordered]
    return tuple(event.event_id for event in ordered), _digest(serialized)


def _runbook_payload(*, steps: list[dict[str, object]] | None = None) -> dict[str, object]:
    if steps is None:
        steps = [
            {
                "id": "target",
                "adapter": "validate-target",
                "source": "target",
                "required": True,
                "timeoutSeconds": 10,
                "retryClass": "none",
                "requiredPermission": "profile:read",
                "outputSchema": "target-v1",
                "idempotencyKeyTemplate": "{incidentId}:target",
            },
            {
                "id": "health",
                "adapter": "dbm-current-health",
                "source": "dbm",
                "required": True,
                "timeoutSeconds": 30,
                "retryClass": "none",
                "requiredPermission": "dbm:health:read",
                "outputSchema": "dbm-health-v1",
                "idempotencyKeyTemplate": "{incidentId}:dbm-health",
            },
        ]
    return {"id": "listener-diagnosis", "version": "1", "steps": steps}


class IncidentContractTimelineCorrectnessV1cTests(unittest.TestCase):
    def test_v10_legacy_envelope_parses_but_is_ineligible_and_v11_requires_identity(self) -> None:
        try:
            legacy = _event(event_id="legacy-v10", schema_version="1.0")
        except ValueError as exc:
            self.fail(f"schemaVersion 1.0 legacy event must parse: {exc}")
        self.assertEqual(legacy.schema_version, "1.0")
        self.assertEqual(legacy.ingested_at, "")
        self.assertEqual(legacy.tenancy_id, "")
        self.assertEqual(legacy.producer, "")
        self.assertEqual(legacy.source_query_or_rule, "")
        self.assertEqual(dict(legacy.database_identity), {})
        self.assertFalse(legacy.supported_for_automation)

        for missing_field in ("tenancyId", "producer"):
            serialized = IncidentEvent.to_dict(_event(event_id="missing-" + missing_field))
            serialized.pop(missing_field)
            with self.subTest(missing_field=missing_field), self.assertRaises(ValueError):
                IncidentEvent.from_dict(serialized, trusted_now=NOW)

    def test_authenticated_producers_converge_incident_but_remain_distinct_delivery_identities(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        producer_a = _event(
            event_id="monitoring-a",
            source="monitoring",
            producer="monitoring-adapter-a",
            idempotency_key="shared-provider-delivery",
        )
        producer_b = _event(
            event_id="monitoring-b",
            source="monitoring",
            producer="monitoring-adapter-b",
            idempotency_key="shared-provider-delivery",
        )

        first = timeline.ingest(producer_a, invocation_scope=_scope(producer_a))
        second = timeline.ingest(producer_b, invocation_scope=_scope(producer_b))
        self.assertEqual(first.incident_id, second.incident_id)
        record = timeline.incident(first.incident_id)
        self.assertEqual(
            {event.event_id for event in record.events},
            {"monitoring-a", "monitoring-b"},
        )
        self.assertEqual(
            {event.producer for event in record.events},
            {"monitoring-adapter-a", "monitoring-adapter-b"},
        )

        replay_a = timeline.ingest(producer_a, invocation_scope=_scope(producer_a))
        replay_b = timeline.ingest(producer_b, invocation_scope=_scope(producer_b))
        self.assertEqual(replay_a.outcome, "duplicate")
        self.assertEqual(replay_b.outcome, "duplicate")
        self.assertEqual(len(timeline.incident(first.incident_id).events), 2)

    def test_equal_time_multisource_events_have_order_and_digest_independent_of_ingest_order(self) -> None:
        monitoring = _event(
            event_id="equal-monitoring",
            source="monitoring",
            producer="shared-adapter",
        )
        logs = _event(
            event_id="equal-logs",
            source="log-analytics",
            producer="shared-adapter",
        )

        first_timeline = IncidentTimeline({"monitoring": 60, "log-analytics": 60})
        first_timeline.ingest(logs, invocation_scope=_scope(logs))
        first_result = first_timeline.ingest(monitoring, invocation_scope=_scope(monitoring))

        second_timeline = IncidentTimeline({"monitoring": 60, "log-analytics": 60})
        second_timeline.ingest(monitoring, invocation_scope=_scope(monitoring))
        second_result = second_timeline.ingest(logs, invocation_scope=_scope(logs))

        first_record = first_timeline.incident(first_result.incident_id)
        second_record = second_timeline.incident(second_result.incident_id)
        expected_order = tuple(
            event.event_id
            for event in sorted((monitoring, logs), key=_event_order_key)
        )
        self.assertEqual(tuple(event.event_id for event in first_record.events), expected_order)
        self.assertEqual(tuple(event.event_id for event in second_record.events), expected_order)
        self.assertEqual(_timeline_order_and_digest(first_record), _timeline_order_and_digest(second_record))

    def test_runbook_rejects_boolean_timeout_and_unknown_retry_classes_but_accepts_none(self) -> None:
        base = _runbook_payload()["steps"]
        assert isinstance(base, list)
        for timeout in (True, False, "30", 30.5):
            step = {**base[0], "timeoutSeconds": timeout}
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                DiagnosticRunbook.from_dict(_runbook_payload(steps=[step]))

        valid = DiagnosticRunbook.from_dict(_runbook_payload())
        self.assertEqual(valid.steps[0].timeout_seconds, 10)
        self.assertEqual(valid.steps[0].retry_class, "none")

        for retry_class in ("unbounded-v2", "custom", "retry-forever"):
            step = {**base[0], "retryClass": retry_class}
            with self.subTest(retry_class=retry_class), self.assertRaises(ValueError):
                DiagnosticRunbook.from_dict(_runbook_payload(steps=[step]))

    def test_runbook_allows_distinct_steps_to_share_source(self) -> None:
        base = _runbook_payload()["steps"]
        assert isinstance(base, list)
        shared = [
            base[0],
            {
                **base[1],
                "id": "sessions",
                "adapter": "dbm-sessions",
                "outputSchema": "dbm-sessions-v1",
                "idempotencyKeyTemplate": "{incidentId}:dbm-sessions",
            },
            {
                **base[1],
                "id": "waits",
                "adapter": "dbm-waits",
                "outputSchema": "dbm-waits-v1",
                "idempotencyKeyTemplate": "{incidentId}:dbm-waits",
            },
        ]
        try:
            runbook = DiagnosticRunbook.from_dict(_runbook_payload(steps=shared))
        except ValueError as exc:
            self.fail(f"distinct diagnostic steps may share a source: {exc}")
        self.assertEqual([step.source for step in runbook.steps], ["target", "dbm", "dbm"])
        self.assertEqual(len({step.step_id for step in runbook.steps}), 3)

    def test_runbook_rejects_exact_duplicate_artifact_steps(self) -> None:
        base = _runbook_payload()["steps"]
        assert isinstance(base, list)
        duplicate = [base[0], dict(base[1]), dict(base[1])]
        with self.assertRaises(ValueError):
            DiagnosticRunbook.from_dict(_runbook_payload(steps=duplicate))


if __name__ == "__main__":
    unittest.main()
