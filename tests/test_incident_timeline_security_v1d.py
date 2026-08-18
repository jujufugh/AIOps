"""RED contracts for PRD03 V1d schema and delivery-identity hardening."""

from __future__ import annotations

import hashlib
import unittest

from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_timeline import (
    AuthenticatedInvocationScope,
    IncidentReplayConflict,
    IncidentTimeline,
)


NOW = "2026-07-31T12:00:00Z"


def _payload(*, event_id: str = "evt-1", schema: str = "1.1", **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schemaVersion": schema,
        "eventId": event_id,
        "correlationId": "corr-orders",
        "idempotencyKey": "provider-key",
        "occurredAt": "2026-07-31T11:59:00Z",
        "ingestedAt": NOW,
        "tenancyId": "tenant-a",
        "producer": "producer-a",
        "source": "monitoring",
        "sourceQueryOrRule": "listener-v1",
        "resource": {"id": "db-orders", "type": "database", "compartmentId": "comp-a"},
        "databaseIdentity": {"dbUniqueName": "ORDERS"},
        "signalType": "availability",
        "severity": "critical",
        "signature": "listener unavailable",
        "dimensions": {"component": "listener"},
        "state": "firing",
        "payloadRef": "object://evidence/sha256:" + hashlib.sha256(event_id.encode()).hexdigest(),
    }
    payload.update(overrides)
    return payload


def _event(**kwargs: object) -> IncidentEvent:
    return IncidentEvent.from_dict(_payload(**kwargs), trusted_now=NOW)


def _scope(event: IncidentEvent, *, provider_delivery_id: str = "delivery-1", **kwargs: object) -> AuthenticatedInvocationScope:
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
        provider_delivery_id=provider_delivery_id,
        **kwargs,
    )


class IncidentTimelineSecurityV1dTests(unittest.TestCase):
    def test_v10_partial_authenticated_extension_is_rejected(self) -> None:
        base = _payload(schema="1.0")
        extension_fields = (
            "ingestedAt",
            "tenancyId",
            "producer",
            "sourceQueryOrRule",
            "databaseIdentity",
            "signature",
            "dimensions",
            "state",
        )
        for field in extension_fields:
            base.pop(field, None)
        accepted: list[str] = []
        for field in extension_fields:
            partial = dict(base)
            partial[field] = _payload()[field]
            try:
                IncidentEvent.from_dict(partial, trusted_now=NOW)
            except ValueError:
                pass
            else:
                accepted.append(f"only:{field}")
        complete = _payload(schema="1.0")
        for field in extension_fields:
            partial = dict(complete)
            partial.pop(field)
            try:
                IncidentEvent.from_dict(partial, trusted_now=NOW)
            except ValueError:
                pass
            else:
                accepted.append(f"missing:{field}")
        self.assertEqual(accepted, [], "schema v1.0 partial extension was accepted")

    def test_partial_v10_mapping_reconstruction_fails_before_timeline_mutation(self) -> None:
        partial = _payload(schema="1.0")
        partial.pop("dimensions")
        timeline = IncidentTimeline({"monitoring": 60})
        scope = AuthenticatedInvocationScope(
            tenancy_id="tenant-a", producer="producer-a", resource_id="db-orders",
            compartment_id="comp-a", source="monitoring", event_id="evt-1",
            correlation_id="corr-orders", idempotency_key="provider-key",
            payload_ref=partial["payloadRef"], trusted_now=NOW,
            provider_delivery_id="delivery-1",
        )
        with self.assertRaises(ValueError):
            timeline.ingest(partial, invocation_scope=scope)
        self.assertEqual(timeline._records, {})
        self.assertEqual(timeline._idempotency, {})

    def test_base_v10_round_trips_and_remains_automation_ineligible(self) -> None:
        base = _payload(schema="1.0")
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
            base.pop(field, None)
        parsed = IncidentEvent.from_dict(base, trusted_now=NOW)
        self.assertFalse(parsed.supported_for_automation)
        try:
            reparsed = IncidentEvent.from_dict(
                IncidentEvent.to_dict(parsed),
                trusted_now=NOW,
            )
        except ValueError as exc:
            self.fail(f"base v1.0 event must round-trip without promotion: {exc}")
        self.assertFalse(reparsed.supported_for_automation)
        self.assertEqual(IncidentEvent.to_dict(reparsed), IncidentEvent.to_dict(parsed))

    def test_provider_delivery_id_must_be_nonempty(self) -> None:
        event = _event()
        with self.assertRaises(ValueError):
            _scope(event, provider_delivery_id="")

    def test_provider_delivery_id_partitions_replays_and_conflicts(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        first = _event(event_id="evt-1")
        second = _event(event_id="evt-2")
        accepted = timeline.ingest(first, invocation_scope=_scope(first, provider_delivery_id="delivery-1"))
        duplicate = timeline.ingest(first, invocation_scope=_scope(first, provider_delivery_id="delivery-1"))
        self.assertEqual(duplicate.outcome, "duplicate")
        with self.assertRaises(IncidentReplayConflict):
            timeline.ingest(second, invocation_scope=_scope(second, provider_delivery_id="delivery-1"))
        try:
            distinct = timeline.ingest(second, invocation_scope=_scope(second, provider_delivery_id="delivery-2"))
        except IncidentReplayConflict as exc:
            self.fail(f"distinct provider delivery IDs must not collide: {exc}")
        self.assertEqual(distinct.outcome, "accepted")
        self.assertEqual(len(timeline.incident(accepted.incident_id).events), 2)

    def test_provider_delivery_identity_isolated_across_tenant_and_producer(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        first = _event(event_id="evt-a", tenancyId="tenant-a", producer="producer-a")
        other_tenant = _event(event_id="evt-b", tenancyId="tenant-b", producer="producer-a")
        other_producer = _event(event_id="evt-c", tenancyId="tenant-a", producer="producer-b")
        first_result = timeline.ingest(first, invocation_scope=_scope(first, provider_delivery_id="same-delivery"))
        tenant_result = timeline.ingest(other_tenant, invocation_scope=_scope(other_tenant, provider_delivery_id="same-delivery"))
        producer_result = timeline.ingest(other_producer, invocation_scope=_scope(other_producer, provider_delivery_id="same-delivery"))
        self.assertNotEqual(first_result.incident_id, tenant_result.incident_id)
        self.assertEqual(first_result.incident_id, producer_result.incident_id)
        self.assertEqual(len(timeline.incident(first_result.incident_id).events), 2)
