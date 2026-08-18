"""Security RED contracts for the PRD03 V1b hardening pass."""

from __future__ import annotations

import unittest
import hashlib
from datetime import timedelta
from unittest.mock import patch

from tests.test_incident_diagnosis_pipeline import (
    NOW, REF, _bundle, _event, _evidence_contracts, _evidence_profile, _profile,
    _runbook, _scope,
)
from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook, RunbookLedger
from oci_aiops_demo.evidence_contracts import EvidenceBundle
from oci_aiops_demo.incident_diagnosis_pipeline import (
    AtomicDiagnosisLedger,
    BoundDiagnosisPlan,
    DiagnosisBindingError,
    DiagnosisResult,
    DiagnosisReplayConflict,
    DiagnosisRequest,
    IncidentDiagnosisPipeline,
    SuppressionAttempt,
)
from oci_aiops_demo.incident_suppression import (
    LocalSuppressionAuthorizer,
    SuppressionEvidence,
    verify_suppression_authorization,
)
from oci_aiops_demo.incident_timeline import IncidentTimeline
from oci_aiops_demo.incident_timeline import LocalTimelineClosureAuthorizer


class DiagnosisSecurityV1bTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timeline = IncidentTimeline({"monitoring": 60})
        event = _event()
        self.incident_id = self.timeline.ingest(event, invocation_scope=_scope(event)).incident_id
        self.event = self.timeline.incident(self.incident_id).events[0]
        self.plan = BoundDiagnosisPlan.bind(
            profile=_profile(), evidence_profile=_evidence_profile(), runbook=_runbook(),
            allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"}, evidence_contracts=_evidence_contracts(),
        )
        self.ledger = AtomicDiagnosisLedger()
        self.authorizer = LocalSuppressionAuthorizer(issuers={"change-system": "key-1"})
        self.pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline, bound_plan=self.plan, atomic_ledger=self.ledger,
            suppression_authorizer=self.authorizer, clock=lambda: NOW,
        )

    def _request(self, *, bundle: EvidenceBundle | None = None, suppression: SuppressionAttempt | None = None) -> DiagnosisRequest:
        return DiagnosisRequest(self.incident_id, self.event.event_id, bundle or _bundle(self.incident_id, profile_digest=self.plan.profile_digest), suppression)

    def _pipeline(self, *, ledger: AtomicDiagnosisLedger | None = None, authorizer=None) -> IncidentDiagnosisPipeline:
        return IncidentDiagnosisPipeline(timeline=self.timeline, bound_plan=self.plan, atomic_ledger=ledger or AtomicDiagnosisLedger(), suppression_authorizer=authorizer or self.authorizer, clock=lambda: NOW)

    def _candidate(self, *, kind: str = "maintenance", approved: bool = True) -> SuppressionEvidence:
        return SuppressionEvidence.from_dict({
            "kind": kind, "resourceId": "db-a", "component": "listener", "action": "listener-restart",
            "changeId": "chg-1", "approved": approved, "startsAt": "2026-07-30T11:00:00Z",
            "endsAt": "2026-07-30T13:00:00Z", "evidenceRef": REF,
        })

    def _authorization_claims(self, candidate: SuppressionEvidence) -> dict[str, object]:
        return {
            "tenancyId": "tenant-a", "compartmentId": "comp-a", "resourceId": "db-a",
            "component": "listener", "action": "listener-restart", "changeId": "chg-1",
            "startsAt": candidate.starts_at, "endsAt": candidate.ends_at, "issuer": "change-system",
            "keyId": "key-1", "policyVersion": "1", "evidenceRef": REF,
            "expiresAt": "2026-07-30T14:00:00Z",
            "eventId": self.event.event_id, "eventDigest": "sha256:" + hashlib.sha256(canonicalize(self.event.to_dict())).hexdigest(), "correlationId": self.event.correlation_id, "producer": self.event.producer, "source": self.event.source, "signature": self.event.signature, "kind": candidate.kind, "approved": candidate.approved,
        }

    def _authorization(self, candidate: SuppressionEvidence, *, authorizer=None):
        issuer = authorizer or self.authorizer
        return issuer.issue(
            self._authorization_claims(candidate),
            trusted_now=NOW,
        )

    def test_legacy_event_identity_cannot_bypass_suppression_binding(self) -> None:
        candidate = self._candidate()
        claims = self._authorization_claims(candidate)
        claims.update({
            "eventId": "legacy",
            "eventDigest": "sha256:" + ("f" * 64),
            "correlationId": "wrong-correlation",
            "producer": "wrong-producer",
            "source": "dbm",
            "signature": "wrong-signature",
        })
        with self.assertRaises((ValueError, PermissionError)):
            self.authorizer.issue(claims, trusted_now=NOW)

    def test_suppression_attempt_changes_are_replay_conflicts_not_unsuppressed_replays(self) -> None:
        self.pipeline.diagnose(self._request())
        candidate = self._candidate()
        authorization = self._authorization(candidate)
        with self.assertRaises(DiagnosisReplayConflict):
            self.pipeline.diagnose(self._request(suppression=SuppressionAttempt(candidate, authorization)))
        fresh_ledger = AtomicDiagnosisLedger()
        fresh = self._pipeline(ledger=fresh_ledger)
        fresh.diagnose(self._request(suppression=SuppressionAttempt(candidate, self._authorization(candidate))))
        with self.assertRaises(DiagnosisReplayConflict):
            fresh.diagnose(self._request())

    def test_mutated_stored_event_attestation_is_rejected_before_ledger(self) -> None:
        original_document = self.event.to_dict()
        object.__setattr__(self.event, "severity", "warning")
        object.__setattr__(self.event, "assert_attested", lambda: True)
        object.__setattr__(self.event, "to_dict", lambda: original_document)
        with patch.object(self.ledger, "execute", side_effect=AssertionError("ledger must not be called")):
            with self.assertRaises(DiagnosisBindingError):
                self.pipeline.diagnose(self._request())
        self.assertEqual(self.ledger.execution_count, 0)

    def test_post_bind_profile_and_evidence_contract_mutation_is_rejected_before_ledger(self) -> None:
        object.__setattr__(self.plan.profile, "freshness_policy", {"maxAgeSeconds": 1})
        object.__setattr__(self.plan, "assert_attested", lambda: True)
        with patch.object(self.ledger, "execute", side_effect=AssertionError("ledger must not be called")):
            with self.assertRaises(DiagnosisBindingError):
                self.pipeline.diagnose(self._request())
        self.assertEqual(self.ledger.execution_count, 0)

        immutable_plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        with self.assertRaises(TypeError):
            immutable_plan.evidence_contracts["dbm"]["metricOrQuery"] = "altered"  # type: ignore[index]
        object.__setattr__(
            immutable_plan,
            "evidence_contracts",
            {
                **_evidence_contracts(),
                "dbm": {
                    **_evidence_contracts()["dbm"],
                    "metricOrQuery": "altered",
                },
            },
        )
        ledger = AtomicDiagnosisLedger()
        pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=immutable_plan,
            atomic_ledger=ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        with patch.object(
            ledger,
            "execute",
            side_effect=AssertionError("mutated contract reached the ledger"),
        ):
            with self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(
                    DiagnosisRequest(
                        self.incident_id,
                        self.event.event_id,
                        _bundle(
                            self.incident_id,
                            profile_digest=immutable_plan.profile_digest,
                        ),
                    )
                )

    def test_later_timeline_event_changes_complete_identity_and_conflicts(self) -> None:
        self.pipeline.diagnose(self._request())
        later = _event(event_id="evt-2")
        self.timeline.ingest(later, invocation_scope=_scope(later))
        with self.assertRaises(DiagnosisReplayConflict):
            self.pipeline.diagnose(self._request())

    def test_verified_closure_invalidates_diagnosis_before_ledger_replay(self) -> None:
        closure_authorizer = LocalTimelineClosureAuthorizer(
            trusted_verifiers={"local-verifier"},
        )
        timeline = IncidentTimeline(
            {"monitoring": 60},
            closure_authorizer=closure_authorizer,
        )
        event = _event()
        incident_id = timeline.ingest(
            event,
            invocation_scope=_scope(event),
        ).incident_id
        retained = timeline.incident(incident_id).events[0]
        ledger = AtomicDiagnosisLedger()
        pipeline = IncidentDiagnosisPipeline(
            timeline=timeline,
            bound_plan=self.plan,
            atomic_ledger=ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        request = DiagnosisRequest(
            incident_id,
            retained.event_id,
            _bundle(
                incident_id,
                profile_digest=self.plan.profile_digest,
            ),
        )
        pipeline.diagnose(request)
        close_now = NOW + timedelta(minutes=5)
        capability = closure_authorizer.issue(
            incident_id=incident_id,
            verifier_identity="local-verifier",
            evidence_ref=REF,
            observed_at=NOW + timedelta(minutes=4),
            expires_at=NOW + timedelta(minutes=10),
            trusted_now=close_now,
        )
        timeline.mark_verified_closed(
            incident_id,
            authorization=capability,
            trusted_now=close_now,
        )
        with patch.object(
            ledger,
            "execute",
            side_effect=AssertionError("closed incident reached the ledger"),
        ):
            with self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(request)

    def test_same_event_id_across_sources_is_ambiguous_and_fails_before_ledger(self) -> None:
        timeline = IncidentTimeline({"monitoring": 60, "dbm": 60})
        cleared = _event(
            event_id="shared-event",
            source="monitoring",
            state="cleared",
        )
        firing = _event(
            event_id="shared-event",
            source="dbm",
            state="firing",
        )
        incident_id = timeline.ingest(
            cleared,
            invocation_scope=_scope(cleared),
        ).incident_id
        self.assertEqual(
            timeline.ingest(
                firing,
                invocation_scope=_scope(firing),
            ).incident_id,
            incident_id,
        )
        plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring", "dbm"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=_evidence_contracts(),
        )
        ledger = AtomicDiagnosisLedger()
        pipeline = IncidentDiagnosisPipeline(
            timeline=timeline,
            bound_plan=plan,
            atomic_ledger=ledger,
            suppression_authorizer=self.authorizer,
            clock=lambda: NOW,
        )
        request = DiagnosisRequest(
            incident_id,
            "shared-event",
            _bundle(incident_id, profile_digest=plan.profile_digest),
        )
        with patch.object(
            ledger,
            "execute",
            side_effect=AssertionError("ambiguous event reached the ledger"),
        ):
            with self.assertRaises(DiagnosisBindingError):
                pipeline.diagnose(request)

    def test_same_valued_dbm_and_probe_are_not_contradictions_but_disagreement_is(self) -> None:
        consistent = self.pipeline.diagnose(self._request(bundle=_bundle(self.incident_id, profile_digest=self.plan.profile_digest, values={"dbm": "failed", "connection-probe": "failed"})))
        self.assertTrue(consistent.hypotheses)
        self.assertFalse(any(h.confidence == "low" for h in consistent.hypotheses))
        disagree_ledger = AtomicDiagnosisLedger()
        disagree = self._pipeline(ledger=disagree_ledger)
        result = disagree.diagnose(self._request(bundle=_bundle(self.incident_id, profile_digest=self.plan.profile_digest, values={"dbm": "healthy", "connection-probe": "failed"})))
        self.assertEqual(result.receipt.status, "inconclusive")
        self.assertTrue(any(h.confidence == "low" for h in result.hypotheses))

    def test_suppression_binds_kind_and_approval_state(self) -> None:
        candidate = self._candidate()
        authorization = self._authorization(candidate)
        for altered in (self._candidate(kind="change"), self._candidate(approved=False)):
            with self.subTest(altered=altered):
                result = self._pipeline().diagnose(self._request(suppression=SuppressionAttempt(altered, self._authorization(candidate))))
                self.assertNotEqual(result.receipt.status, "suppressed")

    def test_suppression_consumption_is_atomic_with_diagnosis_commit(self) -> None:
        candidate = self._candidate()
        authorization = self._authorization(candidate)
        request = self._request(
            suppression=SuppressionAttempt(candidate, authorization),
        )
        with patch.object(
            DiagnosisResult,
            "_create",
            side_effect=RuntimeError("post-suppression construction failure"),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "post-suppression construction failure",
            ):
                self.pipeline.diagnose(request)
        self.assertEqual(self.ledger.execution_count, 0)
        retry = self.pipeline.diagnose(request)
        self.assertEqual(retry.receipt.status, "suppressed")
        self.assertEqual(retry.receipt.suppression.state, "suppressed")
        self.assertEqual(self.ledger.execution_count, 1)

    def test_subclassed_authorizer_cannot_mint_or_consume_a_bypass(self) -> None:
        class ForgedAuthorizer(LocalSuppressionAuthorizer):
            issue_called = False
            consume_called = False

            def issue(self, *args, **kwargs):
                self.issue_called = True
                return object()

            def consume(self, *args, **kwargs):
                self.consume_called = True

        forged = ForgedAuthorizer(issuers={"change-system": "key-1"})
        with self.assertRaises(TypeError):
            self._pipeline(authorizer=forged)
        with self.assertRaises(PermissionError):
            verify_suppression_authorization(
                {},
                trusted_now=NOW,
                verifier=forged,
            )
        self.assertFalse(forged.issue_called)
        self.assertFalse(forged.consume_called)

        exact = LocalSuppressionAuthorizer(issuers={"change-system": "key-1"})
        issue_shadow_called = False

        def issue_shadow(*args, **kwargs):
            nonlocal issue_shadow_called
            issue_shadow_called = True
            return object()

        object.__setattr__(exact, "issue", issue_shadow)
        with self.assertRaises(ValueError):
            verify_suppression_authorization({}, trusted_now=NOW, verifier=exact)
        self.assertFalse(issue_shadow_called)

        candidate = self._candidate()
        authorization = self._authorization(candidate)
        consume_shadow_called = False

        def consume_shadow(*args, **kwargs):
            nonlocal consume_shadow_called
            consume_shadow_called = True

        object.__setattr__(self.authorizer, "consume", consume_shadow)
        result = self.pipeline.diagnose(
            self._request(
                suppression=SuppressionAttempt(candidate, authorization),
            )
        )
        self.assertEqual(result.receipt.status, "suppressed")
        self.assertFalse(consume_shadow_called)

    def test_duplicate_source_rows_and_expired_or_future_evidence_fail_closed(self) -> None:
        duplicate = _bundle(self.incident_id, profile_digest=self.plan.profile_digest)
        object.__setattr__(duplicate, "evidence", duplicate.evidence + (duplicate.evidence[2],))
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(self._request(bundle=duplicate))
        expired = _bundle(self.incident_id, profile_digest=self.plan.profile_digest)
        retention = dict(expired.retention); retention["expiresAt"] = "2026-07-30T11:59:30Z"
        object.__setattr__(expired, "retention", retention)
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(self._request(bundle=expired))
        for timing in ("future",):
            altered = _bundle(self.incident_id, profile_digest=self.plan.profile_digest)
            row = dict(altered.evidence[2])
            row["availableAt"] = "2026-07-29T12:00:00Z" if timing == "expired" else "2026-08-01T12:00:00Z"
            row["resultDigest"] = "sha256:" + hashlib.sha256(canonicalize({k: v for k, v in row.items() if k != "resultDigest"})).hexdigest()
            object.__setattr__(altered, "evidence", altered.evidence[:2] + (row,) + altered.evidence[3:])
            with self.subTest(timing=timing), self.assertRaises(DiagnosisBindingError):
                self.pipeline.diagnose(self._request(bundle=altered))

    def test_required_runbook_step_cannot_be_omitted(self) -> None:
        steps = list(_runbook().steps)
        omitted = DiagnosticRunbook("listener-diagnosis", "1", tuple(steps[1:]))
        with self.assertRaises(ValueError):
            BoundDiagnosisPlan.bind(profile=_profile(), evidence_profile=_evidence_profile(), runbook=omitted, allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable"}, allowed_source_query_or_rules={"listener-v1"}, evidence_contracts=_evidence_contracts())

    def test_required_dbm_tier_and_trigger_allowlists_are_exact(self) -> None:
        for tier in ("none", "disabled", "DISABLED"):
            with self.subTest(tier=tier), self.assertRaises(ValueError):
                BoundDiagnosisPlan.bind(profile=_profile(dbm_tier=tier), evidence_profile=_evidence_profile(), runbook=_runbook(), allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable"}, allowed_source_query_or_rules={"listener-v1"}, evidence_contracts=_evidence_contracts())
        with self.assertRaises(ValueError):
            BoundDiagnosisPlan.bind(profile=_profile(), evidence_profile=_evidence_profile(), runbook=_runbook(), allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable", "arbitrary"}, allowed_source_query_or_rules={"listener-v1", "arbitrary"}, evidence_contracts=_evidence_contracts())

    def test_standalone_runbook_replay_with_changed_outcomes_does_not_return_stale_result(self) -> None:
        ledger = RunbookLedger(); profile = _evidence_profile(); runbook = _runbook()
        outcomes = {"target": {"freshness": "fresh", "evidenceRef": REF}, "dbm": {"freshness": "fresh", "evidenceRef": REF}, "connection-probe": {"freshness": "fresh", "evidenceRef": REF}}
        runbook.run(profile, outcomes, ledger=ledger, incident_id=self.incident_id)
        altered = dict(outcomes); altered["dbm"] = {"freshness": "stale", "evidenceRef": REF}
        with self.assertRaises(ValueError):
            runbook.run(profile, altered, ledger=ledger, incident_id=self.incident_id)

    def test_attestation_and_commitment_reject_forged_or_mutated_results(self) -> None:
        result = self.pipeline.diagnose(self._request())
        result.assert_attested(); self.ledger.assert_committed(result)
        forged = type(result)(result.receipt, result.hypotheses, result.escalation)
        with self.assertRaises(ValueError): forged.assert_attested()
        with self.assertRaises(ValueError): self.ledger.assert_committed(forged)
        object.__setattr__(result.receipt, "status", "suppressed")
        with self.assertRaises(ValueError): result.assert_attested()
        with self.assertRaises(ValueError): self.ledger.assert_committed(result)
        object.__setattr__(result, "assert_attested", lambda: True)
        object.__setattr__(result, "with_replayed", lambda replayed: result)
        with self.assertRaises(ValueError): self.pipeline.diagnose(self._request())

    def test_consistent_failed_evidence_is_attested_high_confidence_for_prd04(self) -> None:
        result = self.pipeline.diagnose(self._request(bundle=_bundle(self.incident_id, profile_digest=self.plan.profile_digest, values={"dbm": "failed", "connection-probe": "failed"})))
        self.assertEqual(result.receipt.status, "diagnosed")
        self.assertTrue(result.hypotheses and all(item.confidence == "high" for item in result.hypotheses))
        result.assert_attested()
        self.ledger.assert_committed(result)


if __name__ == "__main__":
    unittest.main()
