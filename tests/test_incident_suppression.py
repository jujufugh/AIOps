"""Local PRD03 exact-scope suppression and evidence-profile contracts."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.canonical_json import canonicalize
import hashlib
from oci_aiops_demo.incident_suppression import (
    BoundEvidenceProfile, LocalSuppressionAuthorizer, SuppressionEvidence,
    evaluate_suppression, verify_suppression_authorization,
)


TRUSTED_NOW = datetime(2026, 7, 21, 12, 2, tzinfo=timezone.utc)
EVIDENCE_REF = "object://evidence/sha256:" + ("1" * 64)


def event() -> IncidentEvent:
    return IncidentEvent.from_dict(
        {"schemaVersion": "1.1", "eventId": "e-1", "correlationId": "listener-db-a", "idempotencyKey": "k-1",
         "occurredAt": "2026-07-21T12:00:00Z", "ingestedAt": "2026-07-21T12:00:01Z", "tenancyId": "tenant-a", "producer": "local-fixture", "source": "monitoring",
         "sourceQueryOrRule": "listener-v1", "resource": {"id": "ocid-db-a", "type": "database", "compartmentId": "ocid-c"},
         "databaseIdentity": {"dbUniqueName": "orders"}, "signalType": "availability", "severity": "critical",
         "signature": "listener down", "dimensions": {"component": "listener-a", "action": "listener-restart", "changeId": "chg-1"}, "state": "firing",
         "payloadRef": EVIDENCE_REF}, trusted_now=TRUSTED_NOW
    )


class IncidentSuppressionTests(unittest.TestCase):
    def candidate(self, **overrides: object) -> SuppressionEvidence:
        values = {
            "kind": "maintenance", "resourceId": "ocid-db-a", "component": "listener-a", "action": "listener-restart",
            "approved": True, "startsAt": "2026-07-21T11:55:00Z", "endsAt": "2026-07-21T12:05:00Z",
            "evidenceRef": EVIDENCE_REF, "changeId": "chg-1",
        }
        return SuppressionEvidence.from_dict({**values, **overrides})

    def capability(self, candidate: SuppressionEvidence):
        verifier = LocalSuppressionAuthorizer(issuers={"change-authority": "key-1"})
        claims = {
            "tenancyId": "tenant-a", "compartmentId": "ocid-c", "resourceId": candidate.resource_id,
            "component": candidate.component, "action": candidate.action, "changeId": candidate.change_id,
            "startsAt": candidate.starts_at, "endsAt": candidate.ends_at,
            "eventId": event().event_id, "eventDigest": "sha256:" + hashlib.sha256(canonicalize(IncidentEvent.to_dict(event()))).hexdigest(),
            "correlationId": event().correlation_id, "producer": event().producer, "source": event().source,
            "signature": event().signature, "kind": candidate.kind, "approved": candidate.approved,
            "issuer": "change-authority", "keyId": "key-1", "policyVersion": "maintenance-v1",
            "evidenceRef": candidate.evidence_ref, "expiresAt": "2026-07-21T12:10:00Z",
        }
        return verify_suppression_authorization(claims, trusted_now=TRUSTED_NOW, verifier=verifier)

    def test_only_approved_exact_resource_component_and_time_match_suppresses(self) -> None:
        candidate = self.candidate()
        decision = evaluate_suppression(event(), candidate, authorization=self.capability(candidate), trusted_now=TRUSTED_NOW)
        self.assertEqual(decision.state, "suppressed")
        self.assertEqual(decision.reason_code, "approved_exact_scope")
        self.assertEqual(decision.evidence_ref, EVIDENCE_REF)

    def test_mismatched_node_or_window_is_not_suppressed_and_user_action_is_context_only(self) -> None:
        for candidate in (
            self.candidate(component="listener-b"),
            self.candidate(endsAt="2026-07-21T11:59:59Z"),
            self.candidate(kind="user-action"),
        ):
            with self.subTest(candidate=candidate):
                decision = evaluate_suppression(event(), candidate)
                self.assertNotEqual(decision.state, "suppressed")
                self.assertTrue(decision.requires_triage)

    def test_profile_required_gaps_are_inconclusive_while_optional_gaps_are_retained_nonblocking(self) -> None:
        profile = BoundEvidenceProfile.from_dict(
            {"id": "listener-v1", "version": "1.0", "targetId": "ocid-db-a", "journey": "listener",
             "requirements": [
                 {"source": "dbm", "classification": "required_current"},
                 {"source": "connection-probe", "classification": "required_current"},
                 {"source": "ops-insights", "classification": "optional_enrichment"},
             ]}
        )
        result = profile.assess([
            {"source": "dbm", "freshness": "fresh"},
            {"source": "connection-probe", "freshness": "missing"},
            {"source": "ops-insights", "freshness": "unauthorized"},
        ])
        self.assertEqual(result.state, "inconclusive")
        self.assertEqual(result.blocking_gaps, ("connection-probe",))
        self.assertEqual(result.optional_gaps, ("ops-insights",))

        sufficient = profile.assess([
            {"source": "dbm", "freshness": "fresh"},
            {"source": "connection-probe", "freshness": "fresh"},
            {"source": "ops-insights", "freshness": "missing"},
        ])
        self.assertEqual(sufficient.state, "sufficient")
        self.assertEqual(sufficient.optional_gaps, ("ops-insights",))


if __name__ == "__main__":
    unittest.main()
