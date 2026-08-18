"""RED contracts for scheduled detection and incident integrity boundaries.

These tests intentionally describe behavior that the current local implementation
does not yet provide.  They are kept separate from the existing compatibility
contracts so the failures identify the high-severity closure work directly.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_suppression import SuppressionEvidence, evaluate_suppression
from oci_aiops_demo.incident_timeline import AuthenticatedInvocationScope, IncidentTimeline
from oci_aiops_demo.incident_trigger_policy import immediate_trigger_decision
from oci_aiops_demo.scheduled_detection_rules import ScheduledDetectionRule, evaluate_scheduled
from tests.scheduled_fixtures import (
    authenticated_evaluation,
    scoped_health,
    scoped_observations,
    scheduled_inputs,
)


EVALUATED_AT = "2026-07-21T12:05:00Z"
TRUSTED_NOW = "2026-07-21T12:06:00Z"
VALID_PAYLOAD_REF = "object://evidence/sha256:" + ("0" * 64)
COMPLETE_HEALTH = {
    "requiredCollectionFresh": True,
    "scheduledTaskSucceeded": True,
    "parserHealthy": True,
}


def absence_rule() -> ScheduledDetectionRule:
    return ScheduledDetectionRule.from_dict(
        {
            "id": "database-absence",
            "version": "1.0",
            "kind": "absence",
            "frequencySeconds": 300,
            "lateArrivalAllowanceSeconds": 60,
            "overlapSeconds": 60,
            "threshold": 1,
        }
    )


def sequence_rule() -> ScheduledDetectionRule:
    return ScheduledDetectionRule.from_dict(
        {
            "id": "ordered-sequence",
            "version": "1.0",
            "kind": "sequence",
            "frequencySeconds": 300,
            "lateArrivalAllowanceSeconds": 60,
            "overlapSeconds": 60,
            "threshold": 2,
        }
    )


def event_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schemaVersion": "1.1",
        "eventId": "event-1",
        "correlationId": "incident-1",
        "idempotencyKey": "event-1-key",
        "occurredAt": "2026-07-21T12:00:00Z",
        "ingestedAt": "2026-07-21T12:01:00Z",
        "tenancyId": "tenant-a",
        "producer": "local-fixture",
        "source": "monitoring",
        "sourceQueryOrRule": "listener-v1",
        "resource": {"id": "ocid-db-a", "type": "database", "compartmentId": "ocid-c"},
        "databaseIdentity": {"dbUniqueName": "orders"},
        "signalType": "availability",
        "severity": "critical",
        "signature": "listener down",
        "dimensions": {"component": "listener-a", "action": "listener-restart", "changeId": "chg-1"},
        "state": "firing",
        "payloadRef": VALID_PAYLOAD_REF,
    }
    payload.update(overrides)
    return payload


def suppression_candidate(**overrides: object) -> SuppressionEvidence:
    values: dict[str, object] = {
        "kind": "maintenance",
        "resourceId": "ocid-db-a",
        "component": "listener-a",
        "action": "listener-stop",
        "approved": True,
        "startsAt": "2026-07-21T11:55:00Z",
        "endsAt": "2026-07-21T12:05:00Z",
        "evidenceRef": "audit://change/chg-1",
        "changeId": "chg-1",
    }
    values.update(overrides)
    return SuppressionEvidence.from_dict(values)


def invocation_scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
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
        trusted_now=TRUSTED_NOW,
        provider_delivery_id=f"delivery-{event.idempotency_key}",
    )


class ScheduledDetectionIntegrityTests(unittest.TestCase):
    def test_missing_or_unknown_collection_health_is_inconclusive(self) -> None:
        rule = absence_rule()
        for health in (None, {}, {"collectionHealth": "unknown"}, {"parserHealth": "unknown"}):
            with self.subTest(health=health):
                if health is None:
                    observations = scoped_observations(rule, [])
                    expected_health = scoped_health(rule, COMPLETE_HEALTH)
                    authentication = authenticated_evaluation(
                        rule,
                        evaluated_at=EVALUATED_AT,
                        trusted_now=TRUSTED_NOW,
                        health=expected_health,
                        observations=observations,
                    )
                    result = evaluate_scheduled(
                        rule,
                        observations=observations,
                        evaluated_at=EVALUATED_AT,
                        health=None,
                        **authentication,
                    )
                else:
                    result = evaluate_scheduled(
                        rule,
                        evaluated_at=EVALUATED_AT,
                        **scheduled_inputs(
                            rule,
                            observations=[],
                            health=health,
                            evaluated_at=EVALUATED_AT,
                            trusted_now=TRUSTED_NOW,
                        ),
                    )
                self.assertEqual(result.state, "inconclusive")
                self.assertFalse(result.triggered)

    def test_scheduled_evaluation_without_explicit_trusted_clock_fails_closed(self) -> None:
        with self.assertRaises(TypeError):
            evaluate_scheduled(
                absence_rule(),
                observations=[],
                evaluated_at=EVALUATED_AT,
                health=COMPLETE_HEALTH,
            )

    def test_future_and_inverted_observations_are_rejected_with_injected_trusted_time(self) -> None:
        rule = absence_rule()
        observations = [
            {
                "eventTime": "2026-07-21T12:07:00Z",
                "ingestTime": "2026-07-21T12:07:01Z",
            },
            {
                "eventTime": "2026-07-21T12:02:00Z",
                "ingestTime": "2026-07-21T12:01:00Z",
            },
        ]
        result = evaluate_scheduled(
            rule,
            evaluated_at=EVALUATED_AT,
            **scheduled_inputs(
                rule,
                observations=observations,
                health=COMPLETE_HEALTH,
                evaluated_at=EVALUATED_AT,
                trusted_now=TRUSTED_NOW,
            ),
        )
        self.assertIn(result.state, {"inconclusive", "rejected"})
        self.assertFalse(result.triggered)

    def test_sequence_requires_monotonic_event_time_order_not_membership_only(self) -> None:
        rule = sequence_rule()
        reversed_sequence = [
            {"eventTime": "2026-07-21T12:00:00Z", "ingestTime": "2026-07-21T12:00:01Z", "sequenceIndex": 2},
            {"eventTime": "2026-07-21T12:01:00Z", "ingestTime": "2026-07-21T12:01:01Z", "sequenceIndex": 1},
        ]
        result = evaluate_scheduled(
            rule,
            evaluated_at=EVALUATED_AT,
            **scheduled_inputs(
                rule,
                observations=reversed_sequence,
                health=COMPLETE_HEALTH,
                evaluated_at=EVALUATED_AT,
                trusted_now=TRUSTED_NOW,
            ),
        )
        self.assertFalse(result.triggered)
        self.assertNotEqual(result.state, "triggered")

    def test_late_event_remains_attachable_when_explicit_source_lateness_is_configured(self) -> None:
        first = IncidentEvent.from_dict(
            event_payload(eventId="event-first", idempotencyKey="event-first-key", occurredAt="2026-07-21T12:01:00Z", ingestedAt="2026-07-21T12:01:01Z"),
            trusted_now=TRUSTED_NOW,
        )
        late = IncidentEvent.from_dict(
            event_payload(eventId="event-late", idempotencyKey="event-late-key", occurredAt="2026-07-21T11:59:00Z", ingestedAt="2026-07-21T12:02:00Z"),
            trusted_now=TRUSTED_NOW,
        )
        timeline = IncidentTimeline({"monitoring": 60})
        timeline.ingest(first, invocation_scope=invocation_scope(first))
        result = timeline.ingest(late, invocation_scope=invocation_scope(late))
        self.assertIn(result.outcome, {"late_attached", "accepted"})


class IncidentEventIntegrityTests(unittest.TestCase):
    def test_event_time_order_and_freshness_are_enforced_at_ingress(self) -> None:
        for overrides in (
            {"occurredAt": "2026-07-21T12:02:00Z", "ingestedAt": "2026-07-21T12:01:00Z"},
            {"occurredAt": "2026-07-21T12:00:00Z", "ingestedAt": "2026-07-21T12:07:00Z"},
            {"occurredAt": "2026-07-21T12:07:00Z"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    IncidentEvent.from_dict(event_payload(**overrides), trusted_now=TRUSTED_NOW)

    def test_uncontrolled_mutable_or_network_payload_refs_are_rejected_before_timeline_use(self) -> None:
        invalid_refs = (
            "https://example.invalid/evidence/event-1",
            "http://evidence.example/event-1",
            "object://evidence/e-1",
            "object://evidence/one",
            "object://evidence/two",
            "object://evidence/three",
            "object://evidence/new",
            "object://evidence/late",
            "object://evidence/latest",
            "object://evidence/sha256:0",
            "object://evidence/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "object://evidence/sha256:" + ("A" * 64),
            "object://evidence/sha256:" + ("0" * 64) + "?version=2",
            "object://evidence/sha256:" + ("0" * 64) + "#fragment",
            "object://user:pass@evidence/sha256:" + ("0" * 64),
        )
        for payload_ref in invalid_refs:
            with self.subTest(payload_ref=payload_ref):
                with self.assertRaises(ValueError):
                    IncidentEvent.from_dict(event_payload(payloadRef=payload_ref))

    def test_direct_dataclass_payload_ref_bypass_is_rejected_before_timeline_mutation(self) -> None:
        for payload_ref in (
            "object://evidence/latest",
            "object://evidence/e-1",
            "https://example.invalid/evidence/event-1",
        ):
            with self.subTest(payload_ref=payload_ref):
                timeline = IncidentTimeline({"monitoring": 60})
                with self.assertRaises((TypeError, ValueError)):
                    replace(
                        IncidentEvent.from_dict(
                            event_payload(),
                            trusted_now=TRUSTED_NOW,
                        ),
                        payload_ref=payload_ref,
                    )
                with self.assertRaises(ValueError):
                    timeline.incident("incident-1")


class SuppressionAndTriggerIntegrityTests(unittest.TestCase):
    def test_action_mismatch_never_suppresses_even_when_resource_component_and_time_match(self) -> None:
        event = IncidentEvent.from_dict(event_payload(), trusted_now=TRUSTED_NOW)
        decision = evaluate_suppression(event, suppression_candidate(action="listener-stop"))
        self.assertNotEqual(decision.state, "suppressed")
        self.assertTrue(decision.requires_triage)

    def test_missing_action_or_change_identity_never_suppresses(self) -> None:
        for dimensions in (
            {"component": "listener-a", "changeId": "chg-1"},
            {"component": "listener-a", "action": "listener-restart"},
        ):
            with self.subTest(dimensions=dimensions):
                event = IncidentEvent.from_dict(event_payload(dimensions=dimensions), trusted_now=TRUSTED_NOW)
                decision = evaluate_suppression(event, suppression_candidate(action="listener-restart"))
                self.assertNotEqual(decision.state, "suppressed")
                self.assertTrue(decision.requires_triage)

    def test_change_identity_and_controlled_evidence_reference_are_bound_exactly(self) -> None:
        event = IncidentEvent.from_dict(event_payload(), trusted_now=TRUSTED_NOW)
        for candidate in (
            suppression_candidate(action="listener-restart", evidenceRef="audit://change/chg-2"),
            suppression_candidate(action="listener-restart", changeId="chg-1", evidenceRef="https://example.invalid/change/chg-1"),
            suppression_candidate(action="listener-restart", changeId="chg-1", evidenceRef="audit://change/latest"),
        ):
            with self.subTest(candidate=candidate):
                decision = evaluate_suppression(event, candidate)
                self.assertNotEqual(decision.state, "suppressed")
                self.assertTrue(decision.requires_triage)

    def test_unknown_source_or_freshness_is_not_eligible_for_immediate_trigger(self) -> None:
        for source, freshness in (("future-provider", "fresh"), ("monitoring", "unknown"), ("monitoring", "stale")):
            with self.subTest(source=source, freshness=freshness):
                decision = immediate_trigger_decision(source, freshness=freshness)
                self.assertFalse(decision.eligible)


if __name__ == "__main__":
    unittest.main()
