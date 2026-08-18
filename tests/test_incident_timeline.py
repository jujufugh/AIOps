"""Local PRD03 event-time, watermark, and idempotency contracts."""

from __future__ import annotations

import hashlib
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier

from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_timeline import (
    AuthenticatedInvocationScope,
    IncidentReplayConflict,
    IncidentTimeline,
    LocalTimelineClosureAuthorizer,
)


def event(*, event_id: str, key: str, occurred: str, ingested: str, state: str = "firing") -> IncidentEvent:
    payload_digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
    return IncidentEvent.from_dict(
        {"schemaVersion": "1.1", "eventId": event_id, "correlationId": "listener-db-a",
         "idempotencyKey": key, "occurredAt": occurred, "ingestedAt": ingested,
         "tenancyId": "ocid1.tenancy.oc1..local-fixture", "producer": "local.fixture.monitoring",
         "source": "monitoring", "sourceQueryOrRule": "listener-v1", "resource":
         {"id": "ocid-db-a", "type": "database", "compartmentId": "ocid-compartment"},
         "databaseIdentity": {"dbUniqueName": "orders"}, "signalType": "availability",
         "severity": "critical", "signature": "listener unavailable", "dimensions": {},
         "state": state, "payloadRef": f"object://evidence/sha256:{payload_digest}"},
        trusted_now="2026-07-21T12:30:00Z",
    )


def scope(value: IncidentEvent, *, recurrence_approved: bool = False) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=value.tenancy_id, producer=value.producer,
        resource_id=value.resource["id"], compartment_id=value.resource["compartmentId"],
        source=value.source, event_id=value.event_id, correlation_id=value.correlation_id,
        idempotency_key=value.idempotency_key, payload_ref=value.payload_ref,
        trusted_now="2026-07-21T12:30:00Z",
        provider_delivery_id=f"delivery-{value.idempotency_key}",
        recurrence_approved=recurrence_approved,
    )


class IncidentTimelineTests(unittest.TestCase):
    def closure_authorization(
        self,
        incident_id: str,
        *,
        authorizer: LocalTimelineClosureAuthorizer | None = None,
    ):
        verifier = authorizer or LocalTimelineClosureAuthorizer(
            trusted_verifiers={"independent-verifier"}
        )
        capability = verifier.issue(
            incident_id=incident_id,
            verifier_identity="independent-verifier",
            evidence_ref="object://evidence/sha256:" + ("c" * 64),
            observed_at="2026-07-21T12:10:00Z",
            expires_at="2026-07-21T12:15:00Z",
            trusted_now="2026-07-21T12:10:00Z",
        )
        return verifier, capability

    def test_closure_stabilization_cannot_be_configured_below_five_minutes(self) -> None:
        for invalid in (True, 0, 1, 299):
            with self.subTest(closure_stabilization_seconds=invalid):
                with self.assertRaisesRegex(ValueError, "at least 300"):
                    IncidentTimeline(
                        {"monitoring": 60},
                        closure_stabilization_seconds=invalid,
                    )
        IncidentTimeline(
            {"monitoring": 60},
            closure_stabilization_seconds=300,
        )

    def test_tampering_with_identity_scope_or_replay_fields_is_rejected_before_state_mutation(self) -> None:
        fields = {
            "schema_version": "1.2",
            "event_id": "tampered-event",
            "correlation_id": "tampered-correlation",
            "idempotency_key": "tampered-idempotency",
            "occurred_at": "2026-07-21T12:00:02Z",
            "ingested_at": "2026-07-21T12:00:03Z",
            "tenancy_id": "ocid1.tenancy.oc1..tampered",
            "producer": "attacker.producer",
            "source": "audit",
            "source_query_or_rule": "tampered-rule",
            "resource": {"id": "tampered-resource", "type": "database", "compartmentId": "tampered-compartment"},
            "database_identity": {"dbUniqueName": "tampered-db"},
            "signal_type": "security",
            "severity": "warning",
            "signature": "tampered-signature",
            "dimensions": {"component": "tampered-component"},
            "state": "cleared",
            "payload_ref": "object://evidence/sha256:" + ("f" * 64),
        }
        for field, value in fields.items():
            with self.subTest(field=field):
                candidate = event(event_id="original", key="original-key", occurred="2026-07-21T12:00:00Z", ingested="2026-07-21T12:00:01Z")
                object.__setattr__(candidate, field, value)
                timeline = IncidentTimeline({"monitoring": 60})
                with self.assertRaises(ValueError):
                    timeline.ingest(candidate, invocation_scope=scope(event(event_id="original", key="original-key", occurred="2026-07-21T12:00:00Z", ingested="2026-07-21T12:00:01Z")))
                self.assertEqual(timeline._records, {})
                self.assertEqual(timeline._latest_by_correlation, {})
                self.assertEqual(timeline._idempotency, {})

    def test_ordering_uses_occurred_time_and_late_event_is_retained_under_the_existing_incident(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        first_event = event(event_id="new", key="k-new", occurred="2026-07-21T12:05:00Z", ingested="2026-07-21T12:05:01Z")
        late_event = event(event_id="late", key="k-late", occurred="2026-07-21T12:00:00Z", ingested="2026-07-21T12:06:00Z")
        first = timeline.ingest(first_event, invocation_scope=scope(first_event))
        late = timeline.ingest(late_event, invocation_scope=scope(late_event))
        self.assertEqual(first.outcome, "accepted")
        self.assertEqual(late.outcome, "late_attached")
        self.assertTrue(first.incident_id.startswith("incident:"))
        record = timeline.incident(first.incident_id)
        self.assertEqual([item.event_id for item in record.events], ["late", "new"])
        self.assertEqual(record.watermarks["monitoring"], "2026-07-21T12:04:00Z")

    def test_duplicate_delivery_returns_existing_result_without_repeating_timeline_work(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        original = event(event_id="one", key="same-key", occurred="2026-07-21T12:00:00Z", ingested="2026-07-21T12:00:01Z")
        original_result = timeline.ingest(original, invocation_scope=scope(original))
        duplicate = timeline.ingest(original, invocation_scope=scope(original))
        self.assertEqual(duplicate.outcome, "duplicate")
        self.assertEqual(len(timeline.incident(original_result.incident_id).events), 1)

    def test_concurrent_conflicting_replay_is_atomic_and_never_appends_twice(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        first = event(
            event_id="delivery-a",
            key="same-provider-delivery",
            occurred="2026-07-21T12:00:00Z",
            ingested="2026-07-21T12:00:01Z",
        )
        conflicting = event(
            event_id="delivery-b",
            key="same-provider-delivery",
            occurred="2026-07-21T12:00:00Z",
            ingested="2026-07-21T12:00:01Z",
        )
        start = Barrier(2)

        def ingest(candidate: IncidentEvent) -> str:
            start.wait()
            try:
                return timeline.ingest(
                    candidate,
                    invocation_scope=scope(candidate),
                ).outcome
            except IncidentReplayConflict:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(ingest, (first, conflicting)))

        self.assertEqual(sorted(outcomes), ["accepted", "conflict"])
        self.assertEqual(len(timeline._records), 1)
        record = timeline.incident(next(iter(timeline._records)))
        self.assertEqual(len(record.events), 1)

    def test_late_or_replayed_event_cannot_reopen_a_verified_closed_incident_without_recurrence(self) -> None:
        closure_authorizer = LocalTimelineClosureAuthorizer(
            trusted_verifiers={"independent-verifier"}
        )
        timeline = IncidentTimeline(
            {"monitoring": 60},
            closure_authorizer=closure_authorizer,
        )
        first_event = event(event_id="one", key="one", occurred="2026-07-21T12:05:00Z", ingested="2026-07-21T12:05:01Z")
        first = timeline.ingest(first_event, invocation_scope=scope(first_event))
        _, capability = self.closure_authorization(
            first.incident_id,
            authorizer=closure_authorizer,
        )
        timeline.mark_verified_closed(
            first.incident_id,
            authorization=capability,
            trusted_now="2026-07-21T12:10:01Z",
        )
        late_event = event(event_id="two", key="two", occurred="2026-07-21T12:00:30Z", ingested="2026-07-21T12:05:30Z")
        late = timeline.ingest(late_event, invocation_scope=scope(late_event))
        self.assertEqual(late.outcome, "late_attached_closed")
        closed = timeline.incident(first.incident_id)
        self.assertTrue(closed.verified_closed)
        self.assertEqual(closed.closed_by, "independent-verifier")
        self.assertEqual(closed.closure_evidence_ref, "object://evidence/sha256:" + ("c" * 64))

        preclosure_event = event(
            event_id="preclosure",
            key="preclosure",
            occurred="2026-07-21T12:09:59Z",
            ingested="2026-07-21T12:15:00Z",
        )
        preclosure = timeline.ingest(
            preclosure_event,
            invocation_scope=scope(preclosure_event, recurrence_approved=True),
        )
        self.assertEqual(preclosure.outcome, "late_attached_closed")
        self.assertEqual(preclosure.incident_id, first.incident_id)
        self.assertNotIn(f"{first.incident_id}#2", timeline._records)

        recurrence_event = event(event_id="three", key="three", occurred="2026-07-21T12:20:00Z", ingested="2026-07-21T12:20:01Z")
        recurrence = timeline.ingest(
            recurrence_event,
            invocation_scope=scope(recurrence_event, recurrence_approved=True),
        )
        self.assertEqual(recurrence.outcome, "recurrence_opened")
        self.assertEqual(recurrence.incident_id, f"{first.incident_id}#2")

    def test_public_incident_record_is_a_detached_snapshot(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60})
        candidate = event(
            event_id="one",
            key="one",
            occurred="2026-07-21T12:00:00Z",
            ingested="2026-07-21T12:00:01Z",
        )
        result = timeline.ingest(candidate, invocation_scope=scope(candidate))
        snapshot = timeline.incident(result.incident_id)
        snapshot.events.clear()
        snapshot.watermarks.clear()
        snapshot.verified_closed = True
        current = timeline.incident(result.incident_id)
        self.assertEqual(len(current.events), 1)
        self.assertTrue(current.watermarks)
        self.assertFalse(current.verified_closed)

    def test_closure_requires_an_unaltered_one_time_verifier_capability(self) -> None:
        closure_authorizer = LocalTimelineClosureAuthorizer(
            trusted_verifiers={"independent-verifier"}
        )
        timeline = IncidentTimeline(
            {"monitoring": 60},
            closure_authorizer=closure_authorizer,
        )
        candidate = event(
            event_id="one",
            key="one",
            occurred="2026-07-21T12:00:00Z",
            ingested="2026-07-21T12:00:01Z",
        )
        result = timeline.ingest(candidate, invocation_scope=scope(candidate))
        with self.assertRaises(PermissionError):
            timeline.mark_verified_closed(
                result.incident_id,
                authorization=None,
                trusted_now="2026-07-21T12:10:01Z",
            )
        _, wrong_capability = self.closure_authorization(
            result.incident_id + "#wrong",
            authorizer=closure_authorizer,
        )
        with self.assertRaises(PermissionError):
            timeline.mark_verified_closed(
                result.incident_id,
                authorization=wrong_capability,
                trusted_now="2026-07-21T12:10:01Z",
            )
        _, capability = self.closure_authorization(
            result.incident_id,
            authorizer=closure_authorizer,
        )
        original_ref = capability.evidence_ref
        object.__setattr__(
            capability,
            "evidence_ref",
            "object://evidence/sha256:" + ("d" * 64),
        )
        with self.assertRaises(PermissionError):
            timeline.mark_verified_closed(
                result.incident_id,
                authorization=capability,
                trusted_now="2026-07-21T12:10:01Z",
            )
        object.__setattr__(capability, "evidence_ref", original_ref)
        timeline.mark_verified_closed(
            result.incident_id,
            authorization=capability,
            trusted_now="2026-07-21T12:10:01Z",
        )
        with self.assertRaises(PermissionError):
            timeline.mark_verified_closed(
                result.incident_id,
                authorization=capability,
                trusted_now=datetime(2026, 7, 21, 12, 10, 2, tzinfo=timezone.utc),
            )
        self.assertTrue(timeline.incident(result.incident_id).verified_closed)

    def test_closure_observation_must_follow_latest_event_and_full_stabilization(self) -> None:
        closure_authorizer = LocalTimelineClosureAuthorizer(
            trusted_verifiers={"independent-verifier"}
        )
        timeline = IncidentTimeline(
            {"monitoring": 60},
            closure_authorizer=closure_authorizer,
        )
        candidate = event(
            event_id="newest",
            key="newest",
            occurred="2026-07-21T12:05:00Z",
            ingested="2026-07-21T12:05:01Z",
        )
        result = timeline.ingest(candidate, invocation_scope=scope(candidate))
        stale = closure_authorizer.issue(
            incident_id=result.incident_id,
            verifier_identity="independent-verifier",
            evidence_ref="object://evidence/sha256:" + ("d" * 64),
            observed_at="2026-07-21T12:09:59Z",
            expires_at="2026-07-21T12:15:00Z",
            trusted_now="2026-07-21T12:10:00Z",
        )

        with self.assertRaisesRegex(PermissionError, "stabilization"):
            timeline.mark_verified_closed(
                result.incident_id,
                authorization=stale,
                trusted_now="2026-07-21T12:10:01Z",
            )

        self.assertFalse(timeline.incident(result.incident_id).verified_closed)

    def test_authenticated_scope_mismatch_is_rejected_after_reconstruction_before_mutation(self) -> None:
        candidate = event(event_id="one", key="one", occurred="2026-07-21T12:00:00Z", ingested="2026-07-21T12:00:01Z")
        trusted = scope(candidate)
        object.__setattr__(candidate, "event_id", "attacker-event")
        timeline = IncidentTimeline({"monitoring": 60})
        with self.assertRaises(ValueError):
            timeline.ingest(candidate, invocation_scope=trusted)
        self.assertEqual(timeline._records, {})


if __name__ == "__main__":
    unittest.main()
