"""PRD04 hardening contracts added from independent final review."""

from __future__ import annotations

import hashlib
import hmac
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from unittest.mock import patch

from tests.test_governed_remediation_pipeline import (
    COMPARTMENT,
    LISTENER,
    NOW,
    RESOURCE,
    TENANCY,
    _committed_diagnosis,
    _pipeline,
    _policy,
)
from oci_aiops_demo.governed_remediation_pipeline import (
    AtomicRemediationLedger,
    BoundListenerRemediationPolicy,
    GovernedRemediationPipeline,
    LocalRemediationSnapshotAuthenticator,
    RemediationRequest,
    RemediationResult,
)
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan
from oci_aiops_demo.canonical_json import canonicalize

SNAPSHOT_SECRET = b"x" * 32


def _snapshot_authority() -> LocalRemediationSnapshotAuthenticator:
    return LocalRemediationSnapshotAuthenticator(
        key_id="local-remediation-snapshot-v1",
        secret=SNAPSHOT_SECRET,
        max_ttl_seconds=120,
    )


def _resign_snapshot_envelope(envelope: dict[str, object]) -> None:
    body = {
        key: value
        for key, value in envelope.items()
        if key != "signature"
    }
    envelope["signature"] = hmac.new(
        SNAPSHOT_SECRET,
        canonicalize(body),
        hashlib.sha256,
    ).hexdigest()


class GovernedRemediationHardeningV1bTests(unittest.TestCase):
    def test_snapshot_requires_authenticated_envelope_and_round_trips(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        ledger = AtomicRemediationLedger()
        result = _pipeline(
            diagnosis_ledger,
            ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        raw_snapshot = ledger.snapshot()
        authority = _snapshot_authority()

        with self.assertRaises(ValueError):
            AtomicRemediationLedger.from_snapshot(raw_snapshot)

        envelope = authority.seal(
            ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )
        json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        self.assertEqual(
            set(envelope),
            {
                "schemaVersion",
                "canonicalization",
                "signatureAlgorithm",
                "messageType",
                "keyId",
                "issuedAt",
                "expiresAt",
                "snapshot",
                "signature",
            },
        )
        self.assertEqual(
            envelope["messageType"],
            "PRD04_REMEDIATION_PLANNING_SNAPSHOT",
        )
        self.assertEqual(envelope["snapshot"], raw_snapshot)

        rebuilt = authority.restore(
            envelope,
            trusted_now=NOW + timedelta(seconds=1),
        )
        rebuilt.assert_committed(result)
        self.assertEqual(rebuilt.plan_count, 1)

    def test_authenticated_snapshot_rejects_fully_rehashed_scope_forgery(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        ledger = AtomicRemediationLedger()
        _pipeline(
            diagnosis_ledger,
            ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        authority = _snapshot_authority()
        envelope = authority.seal(
            ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )
        forged = deepcopy(envelope)
        entry = forged["snapshot"]["entries"][0]
        serialized_result = entry["result"]
        plan = serialized_result["plan"]
        decision = serialized_result["decision"]
        plan["target"]["resourceId"] = "ocid1.database.oc1..forged"
        plan["planDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    key: value
                    for key, value in plan.items()
                    if key != "planDigest"
                }
            )
        ).hexdigest()
        decision["planDigest"] = plan["planDigest"]
        decision["decisionDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    key: value
                    for key, value in decision.items()
                    if key != "decisionDigest"
                }
            )
        ).hexdigest()
        serialized_result["semanticDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "plan": plan,
                    "decision": decision,
                    "policyDigest": serialized_result["policyDigest"],
                }
            )
        ).hexdigest()
        entry["scopeKey"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "incidentId": plan["incidentId"],
                    "tenancyId": plan["target"]["tenancyId"],
                    "compartmentId": plan["target"]["compartmentId"],
                    "resourceId": plan["target"]["resourceId"],
                    "listenerId": plan["parameters"]["listenerId"],
                    "serviceName": plan["parameters"]["serviceName"],
                }
            )
        ).hexdigest()
        entry["inputDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "diagnosisResultDigest": (
                        decision["diagnosisResultDigest"]
                    ),
                    "planId": plan["planId"],
                }
            )
        ).hexdigest()

        internally_valid = AtomicRemediationLedger._from_verified_snapshot(
            forged["snapshot"],
            trusted_now=NOW,
        )
        self.assertEqual(internally_valid.plan_count, 1)
        with self.assertRaises(ValueError):
            authority.restore(
                forged,
                trusted_now=NOW + timedelta(seconds=1),
            )

    def test_snapshot_envelope_rejects_metadata_key_and_signature_tampering(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        ledger = AtomicRemediationLedger()
        _pipeline(
            diagnosis_ledger,
            ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        authority = _snapshot_authority()
        envelope = authority.seal(
            ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )
        mutations = {
            "schemaVersion": "2.0",
            "canonicalization": "other",
            "signatureAlgorithm": "other",
            "messageType": "OTHER_PROTOCOL",
            "keyId": "other-key",
            "issuedAt": "2026-07-30T12:00:01Z",
            "expiresAt": "2026-07-30T12:01:59Z",
            "signature": "0" * 64,
        }
        for field, forged_value in mutations.items():
            tampered = deepcopy(envelope)
            tampered[field] = forged_value
            with self.subTest(field=field), self.assertRaises(ValueError):
                authority.restore(
                    tampered,
                    trusted_now=NOW + timedelta(seconds=1),
                )

        extra = deepcopy(envelope)
        extra["unexpected"] = "field"
        missing = deepcopy(envelope)
        missing.pop("messageType")
        wrong_authority = LocalRemediationSnapshotAuthenticator(
            key_id="local-remediation-snapshot-v1",
            secret=b"y" * 32,
            max_ttl_seconds=120,
        )
        for name, candidate, verifier in (
            ("extra-field", extra, authority),
            ("missing-field", missing, authority),
            ("wrong-secret", envelope, wrong_authority),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                verifier.restore(
                    candidate,
                    trusted_now=NOW + timedelta(seconds=1),
                )

    def test_snapshot_trusted_time_ttl_and_plan_expiry_are_enforced(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        ledger = AtomicRemediationLedger()
        _pipeline(
            diagnosis_ledger,
            ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        authority = _snapshot_authority()
        envelope = authority.seal(
            ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )

        before_expiry = authority.restore(
            envelope,
            trusted_now=NOW + timedelta(seconds=119),
        )
        self.assertEqual(before_expiry.plan_count, 1)
        for name, trusted_now in (
            ("before-issuance", NOW - timedelta(seconds=1)),
            ("at-expiry", NOW + timedelta(seconds=120)),
            ("after-expiry", NOW + timedelta(seconds=121)),
            ("naive", datetime(2026, 7, 30, 12, 0, 1)),
            ("non-datetime", "2026-07-30T12:00:01Z"),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                authority.restore(
                    envelope,
                    trusted_now=trusted_now,
                )

        invalid_windows = (
            (NOW, NOW),
            (NOW, NOW - timedelta(seconds=1)),
            (NOW, NOW + timedelta(seconds=121)),
            (
                datetime(2026, 7, 30, 12, 0, 0),
                NOW + timedelta(seconds=1),
            ),
        )
        for issued_at, expires_at in invalid_windows:
            with self.subTest(
                issued_at=issued_at,
                expires_at=expires_at,
            ), self.assertRaises(ValueError):
                authority.seal(
                    ledger,
                    issued_at=issued_at,
                    expires_at=expires_at,
                )

        long_envelope_authority = LocalRemediationSnapshotAuthenticator(
            key_id="local-remediation-snapshot-v1",
            secret=SNAPSHOT_SECRET,
            max_ttl_seconds=300,
        )
        long_envelope = long_envelope_authority.seal(
            ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=300),
        )
        with self.assertRaises(ValueError):
            long_envelope_authority.restore(
                long_envelope,
                trusted_now=NOW + timedelta(seconds=120),
            )

    def test_plan_cannot_be_constructed_without_the_validating_factory(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        valid = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))

        with self.assertRaises(TypeError):
            GovernedRemediationPlan(
                valid.plan.to_dict(),
                valid.plan.plan_digest,
            )

    def test_serialized_plan_digest_must_equal_the_attested_property(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        result = _pipeline(
            diagnosis_ledger,
            remediation_ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        tampered = result.plan.to_dict()
        tampered["planDigest"] = "sha256:" + ("0" * 64)
        object.__setattr__(result.plan, "data", tampered)

        self.assertFalse(result.plan.validate_digest())
        with self.assertRaises(ValueError):
            result.assert_attested()
        with self.assertRaises(ValueError):
            remediation_ledger.assert_committed(result)

    def test_rehashed_plan_must_still_satisfy_the_exact_plan_schema(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        valid = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        plan_data = valid.plan.to_dict()
        plan_data["actionType"] = "generic-sql"
        plan_data["planDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    key: value
                    for key, value in plan_data.items()
                    if key != "planDigest"
                }
            )
        ).hexdigest()
        object.__setattr__(valid.plan, "data", plan_data)
        object.__setattr__(
            valid.plan,
            "plan_digest",
            plan_data["planDigest"],
        )
        decision = replace(
            valid.decision,
            plan_digest=plan_data["planDigest"],
            decision_digest="",
        )
        decision_body = {
            key: value
            for key, value in decision.to_dict().items()
            if key != "decisionDigest"
        }
        decision = replace(
            decision,
            decision_digest="sha256:"
            + hashlib.sha256(canonicalize(decision_body)).hexdigest(),
        )
        object.__setattr__(valid, "decision", decision)
        semantic_digest = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "plan": plan_data,
                    "decision": decision.to_dict(),
                    "policyDigest": valid.policy_digest,
                }
            )
        ).hexdigest()
        object.__setattr__(valid, "semantic_digest", semantic_digest)
        object.__setattr__(valid, "_attested_digest", semantic_digest)

        self.assertFalse(valid.plan.validate_digest())
        with self.assertRaises(ValueError):
            valid.assert_attested()
        ledger = AtomicRemediationLedger()
        with self.assertRaises(ValueError):
            ledger.commit_once(
                "rehashed-invalid-plan",
                "rehashed-invalid-input",
                lambda: valid,
            )
        self.assertEqual(ledger.plan_count, 0)

    def test_plan_instance_method_shadow_cannot_hide_invalid_schema(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        original_plan = result.plan.to_dict()
        tampered_plan = deepcopy(original_plan)
        tampered_plan["actionType"] = "generic-sql"
        object.__setattr__(result.plan, "data", tampered_plan)
        object.__setattr__(
            result.plan,
            "validate_digest",
            lambda: True,
        )
        object.__setattr__(
            result.plan,
            "to_dict",
            lambda: deepcopy(original_plan),
        )

        with self.assertRaises(ValueError):
            result.assert_attested()

    def test_tampered_plan_digest_invalidates_result_and_ledger_commitment(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        pipeline = _pipeline(
            diagnosis_ledger,
            remediation_ledger,
            _policy(diagnosis),
        )
        result = pipeline.prepare(RemediationRequest(diagnosis))
        result.assert_attested()
        remediation_ledger.assert_committed(result)

        object.__setattr__(
            result.plan,
            "plan_digest",
            "sha256:" + ("f" * 64),
        )

        with self.assertRaises(ValueError):
            result.assert_attested()
        with self.assertRaises(ValueError):
            remediation_ledger.assert_committed(result)

    def test_individually_valid_plan_and_decision_from_different_results_do_not_attest(
        self,
    ) -> None:
        ledger_a, diagnosis_a = _committed_diagnosis()
        result_a = _pipeline(
            ledger_a,
            AtomicRemediationLedger(),
            _policy(diagnosis_a),
        ).prepare(RemediationRequest(diagnosis_a))
        ledger_b, diagnosis_b = _committed_diagnosis(
            resource="ocid1.database.oc1..other",
            correlation="corr-db-other",
        )
        result_b = _pipeline(
            ledger_b,
            AtomicRemediationLedger(),
            _policy(
                diagnosis_b,
                resource="ocid1.database.oc1..other",
            ),
        ).prepare(RemediationRequest(diagnosis_b))
        result_a.assert_attested()
        result_b.assert_attested()
        self.assertTrue(result_a.plan.validate_digest())
        self.assertNotEqual(
            result_a.plan.plan_digest,
            result_b.decision.plan_digest,
        )

        semantic_digest = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "plan": result_a.plan.to_dict(),
                    "decision": result_b.decision.to_dict(),
                    "policyDigest": result_a.policy_digest,
                }
            )
        ).hexdigest()
        mismatched = RemediationResult(
            result_a.plan,
            result_b.decision,
            False,
            semantic_digest,
            semantic_digest,
            policy_digest=result_a.policy_digest,
        )

        with self.assertRaises(ValueError):
            mismatched.assert_attested()

    def test_rehashed_decision_redundant_fields_must_match_plan(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        mutations = {
            "evidence_profile_digest": "sha256:" + ("f" * 64),
            "policy_version": "policy-forged",
            "issued_at": "2026-07-30T12:00:01Z",
            "expires_at": "2026-07-30T12:01:59Z",
        }

        for field, forged_value in mutations.items():
            with self.subTest(field=field):
                decision = replace(
                    result.decision,
                    **{field: forged_value, "decision_digest": ""},
                )
                decision_body = {
                    key: value
                    for key, value in decision.to_dict().items()
                    if key != "decisionDigest"
                }
                decision = replace(
                    decision,
                    decision_digest="sha256:"
                    + hashlib.sha256(
                        canonicalize(decision_body)
                    ).hexdigest(),
                )
                forged = RemediationResult._make(
                    result.plan,
                    decision,
                    policy_digest=result.policy_digest,
                )

                with self.assertRaises(ValueError):
                    forged.assert_attested()

    def test_rehashed_decision_diagnosis_must_match_plan_identity(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        decision = replace(
            result.decision,
            diagnosis_result_digest="sha256:" + ("f" * 64),
            decision_digest="",
        )
        decision_body = {
            key: value
            for key, value in decision.to_dict().items()
            if key != "decisionDigest"
        }
        decision = replace(
            decision,
            decision_digest="sha256:"
            + hashlib.sha256(canonicalize(decision_body)).hexdigest(),
        )
        forged = RemediationResult._make(
            result.plan,
            decision,
            policy_digest=result.policy_digest,
        )

        with self.assertRaises(ValueError):
            forged.assert_attested()

    def test_listener_remediation_policy_rejects_non_database_resource_type(
        self,
    ) -> None:
        _, diagnosis = _committed_diagnosis()

        with self.assertRaises(ValueError):
            BoundListenerRemediationPolicy.bind(
                tenancy_id=TENANCY,
                compartment_id=COMPARTMENT,
                resource_id=RESOURCE,
                resource_type="compute",
                listener_id=LISTENER,
                service_name=diagnosis.receipt.service_name,
                scope="client",
                diagnosis_policy_digest=diagnosis.receipt.policy_digest,
                diagnosis_profile_digest=(
                    diagnosis.receipt.required_evidence_profile_digest
                ),
                diagnosis_runbook_digest=diagnosis.receipt.runbook_digest,
                action_type="restart_database_listener",
                policy_version="policy-2026-07",
                plan_ttl_seconds=120,
                timeout_seconds=120,
            )

    def test_listener_plan_parser_rejects_non_database_target(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        payload = result.plan.to_dict()
        payload.pop("planDigest")
        payload["target"]["resourceId"] = "ocid1.instance.oc1..compute"
        payload["target"]["resourceType"] = "compute"

        with self.assertRaises(ValueError):
            GovernedRemediationPlan.from_dict(
                payload,
                trusted_now=NOW,
            )

    def test_database_plan_parser_rejects_non_database_ocid_family(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        payload = result.plan.to_dict()
        payload.pop("planDigest")
        payload["target"]["resourceId"] = "ocid1.instance.oc1..compute"

        with self.assertRaises(ValueError):
            GovernedRemediationPlan.from_dict(
                payload,
                trusted_now=NOW,
            )

    def test_policy_cannot_be_constructed_without_the_validating_factory(
        self,
    ) -> None:
        _, diagnosis = _committed_diagnosis()
        valid = _policy(diagnosis)

        with self.assertRaises(TypeError):
            BoundListenerRemediationPolicy(
                **valid.to_dict(),
                _attested_digest=valid.policy_digest,
            )

    def test_rehashed_policy_semantics_fail_before_remediation_ledger(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        policy = _policy(diagnosis)
        object.__setattr__(policy, "resource_type", "compute")
        forged_digest = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    key: value
                    for key, value in policy.to_dict().items()
                    if key != "policy_digest"
                }
            )
        ).hexdigest()
        object.__setattr__(policy, "policy_digest", forged_digest)
        object.__setattr__(policy, "_attested_digest", forged_digest)
        remediation_ledger = AtomicRemediationLedger()
        pipeline = _pipeline(
            diagnosis_ledger,
            remediation_ledger,
            policy,
        )

        with patch.object(
            AtomicRemediationLedger,
            "commit_once",
            side_effect=AssertionError(
                "invalid policy reached remediation ledger"
            ),
        ):
            with self.assertRaises(ValueError):
                pipeline.prepare(RemediationRequest(diagnosis))
        self.assertEqual(remediation_ledger.plan_count, 0)

    def test_policy_serializer_shadow_fails_before_remediation_ledger(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        policy = _policy(diagnosis)
        original = policy.to_dict()
        object.__setattr__(policy, "resource_type", "compute")
        object.__setattr__(
            policy,
            "to_dict",
            lambda: deepcopy(original),
        )
        remediation_ledger = AtomicRemediationLedger()

        with patch.object(
            AtomicRemediationLedger,
            "commit_once",
            side_effect=AssertionError(
                "shadowed policy reached remediation ledger"
            ),
        ):
            with self.assertRaises(ValueError):
                _pipeline(
                    diagnosis_ledger,
                    remediation_ledger,
                    policy,
                ).prepare(RemediationRequest(diagnosis))
        self.assertEqual(remediation_ledger.plan_count, 0)

    def test_policy_for_another_service_cannot_plan_from_committed_diagnosis(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        policy = BoundListenerRemediationPolicy.bind(
            tenancy_id=TENANCY,
            compartment_id=COMPARTMENT,
            resource_id=RESOURCE,
            resource_type="database",
            listener_id=LISTENER,
            service_name=diagnosis.receipt.service_name + "-other",
            scope="client",
            diagnosis_policy_digest=diagnosis.receipt.policy_digest,
            diagnosis_profile_digest=(
                diagnosis.receipt.required_evidence_profile_digest
            ),
            diagnosis_runbook_digest=diagnosis.receipt.runbook_digest,
            action_type="restart_database_listener",
            policy_version="policy-2026-07",
            plan_ttl_seconds=120,
            timeout_seconds=120,
        )
        pipeline = _pipeline(
            diagnosis_ledger,
            remediation_ledger,
            policy,
        )

        with self.assertRaises(ValueError):
            pipeline.prepare(RemediationRequest(diagnosis))
        self.assertEqual(remediation_ledger.plan_count, 0)

    def test_emitted_plan_preserves_the_diagnosed_service_identity(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        result = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))

        self.assertEqual(
            result.plan.to_dict()["parameters"]["serviceName"],
            diagnosis.receipt.service_name,
        )

    def test_naive_clock_is_rejected_before_remediation_ledger(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        pipeline = GovernedRemediationPipeline(
            diagnosis_ledger=diagnosis_ledger,
            remediation_ledger=remediation_ledger,
            bound_policy=_policy(diagnosis),
            clock=lambda: datetime(2026, 7, 30, 12, 0, 0),
        )

        with self.assertRaises(ValueError):
            pipeline.prepare(RemediationRequest(diagnosis))
        self.assertEqual(remediation_ledger.plan_count, 0)

    def test_same_diagnosis_and_policy_replay_preserves_original_plan_window(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        current_time = [NOW]
        pipeline = GovernedRemediationPipeline(
            diagnosis_ledger=diagnosis_ledger,
            remediation_ledger=remediation_ledger,
            bound_policy=_policy(diagnosis),
            clock=lambda: current_time[0],
        )

        first = pipeline.prepare(RemediationRequest(diagnosis))
        current_time[0] = NOW + timedelta(seconds=1)
        second = pipeline.prepare(RemediationRequest(diagnosis))

        self.assertFalse(first.replayed)
        self.assertTrue(second.replayed)
        self.assertEqual(remediation_ledger.plan_count, 1)
        self.assertEqual(second.plan.to_dict(), first.plan.to_dict())
        self.assertEqual(second.decision.to_dict(), first.decision.to_dict())
        self.assertEqual(second.semantic_digest, first.semantic_digest)
        self.assertEqual(
            second.plan.to_dict()["issuedAt"],
            "2026-07-30T12:00:00Z",
        )
        self.assertEqual(
            second.plan.to_dict()["expiresAt"],
            "2026-07-30T12:02:00Z",
        )

    def test_expired_replay_requires_a_new_evaluated_plan(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        current_time = [NOW]
        pipeline = GovernedRemediationPipeline(
            diagnosis_ledger=diagnosis_ledger,
            remediation_ledger=remediation_ledger,
            bound_policy=_policy(diagnosis),
            clock=lambda: current_time[0],
        )
        first = pipeline.prepare(RemediationRequest(diagnosis))
        current_time[0] = NOW + timedelta(seconds=120)

        with self.assertRaisesRegex(
            ValueError,
            "expired.*new evaluated plan",
        ):
            pipeline.prepare(RemediationRequest(diagnosis))

        self.assertFalse(first.replayed)
        self.assertEqual(remediation_ledger.plan_count, 1)
        remediation_ledger.assert_committed(first)

    def test_replay_before_original_plan_window_fails_closed(self) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        current_time = [NOW]
        pipeline = GovernedRemediationPipeline(
            diagnosis_ledger=diagnosis_ledger,
            remediation_ledger=remediation_ledger,
            bound_policy=_policy(diagnosis),
            clock=lambda: current_time[0],
        )
        first = pipeline.prepare(RemediationRequest(diagnosis))
        current_time[0] = NOW - timedelta(seconds=1)

        with self.assertRaisesRegex(ValueError, "not yet valid"):
            pipeline.prepare(RemediationRequest(diagnosis))

        self.assertFalse(first.replayed)
        self.assertEqual(remediation_ledger.plan_count, 1)
        remediation_ledger.assert_committed(first)

    def test_remediation_snapshot_is_canonical_pure_json_not_live_objects(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        remediation_ledger = AtomicRemediationLedger()
        result = _pipeline(
            diagnosis_ledger,
            remediation_ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))

        snapshot = remediation_ledger.snapshot()
        json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
        self.assertEqual(
            set(snapshot),
            {"schemaVersion", "inputBinding", "entries"},
        )
        self.assertEqual(snapshot["schemaVersion"], "1.1")
        self.assertEqual(
            snapshot["inputBinding"],
            "diagnosis-result-and-plan-id-v1",
        )
        self.assertIsInstance(snapshot["entries"], list)
        self.assertEqual(len(snapshot["entries"]), 1)
        entry = snapshot["entries"][0]
        self.assertEqual(
            set(entry),
            {"scopeKey", "inputDigest", "result"},
        )
        self.assertEqual(
            set(entry["result"]),
            {"plan", "decision", "policyDigest", "semanticDigest"},
        )
        self.assertEqual(entry["result"]["plan"], result.plan.to_dict())
        self.assertEqual(
            entry["result"]["decision"],
            result.decision.to_dict(),
        )
        self.assertEqual(
            entry["result"]["policyDigest"],
            result.policy_digest,
        )
        self.assertEqual(
            entry["result"]["semanticDigest"],
            result.semantic_digest,
        )

    def test_snapshot_rejects_valid_result_transplanted_under_another_scope(
        self,
    ) -> None:
        ledger_a, diagnosis_a = _committed_diagnosis()
        remediation_a = AtomicRemediationLedger()
        _pipeline(
            ledger_a,
            remediation_a,
            _policy(diagnosis_a),
        ).prepare(RemediationRequest(diagnosis_a))
        authority = _snapshot_authority()
        envelope_a = authority.seal(
            remediation_a,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )

        other_resource = "ocid1.database.oc1..other"
        ledger_b, diagnosis_b = _committed_diagnosis(
            resource=other_resource,
            correlation="corr-db-other",
        )
        remediation_b = AtomicRemediationLedger()
        _pipeline(
            ledger_b,
            remediation_b,
            _policy(diagnosis_b, resource=other_resource),
        ).prepare(RemediationRequest(diagnosis_b))
        envelope_b = authority.seal(
            remediation_b,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )

        transplanted = deepcopy(envelope_a)
        transplanted["snapshot"]["entries"][0]["result"] = deepcopy(
            envelope_b["snapshot"]["entries"][0]["result"]
        )
        _resign_snapshot_envelope(transplanted)

        with self.assertRaises(ValueError):
            authority.restore(
                transplanted,
                trusted_now=NOW + timedelta(seconds=1),
            )

    def test_planning_snapshot_cannot_be_rehashed_into_approved_state(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        ledger = AtomicRemediationLedger()
        _pipeline(
            diagnosis_ledger,
            ledger,
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        authority = _snapshot_authority()
        elevated = deepcopy(
            authority.seal(
                ledger,
                issued_at=NOW,
                expires_at=NOW + timedelta(seconds=120),
            )
        )
        serialized_result = elevated["snapshot"]["entries"][0]["result"]
        decision = serialized_result["decision"]
        decision["status"] = "APPROVED"
        decision["decisionDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    key: value
                    for key, value in decision.items()
                    if key != "decisionDigest"
                }
            )
        ).hexdigest()
        serialized_result["semanticDigest"] = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "plan": serialized_result["plan"],
                    "decision": decision,
                    "policyDigest": serialized_result["policyDigest"],
                }
            )
        ).hexdigest()
        _resign_snapshot_envelope(elevated)

        with self.assertRaises(ValueError):
            authority.restore(
                elevated,
                trusted_now=NOW + timedelta(seconds=1),
            )

    def test_ledger_rejects_non_exact_result_output_and_allows_valid_retry(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        valid = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        valid.assert_attested()

        class ForgedResultSubclass(RemediationResult):
            def assert_attested(self) -> bool:
                return True

        invalid_outputs = (
            object(),
            ForgedResultSubclass(
                valid.plan,
                valid.decision,
                False,
                valid.semantic_digest,
                valid.semantic_digest,
            ),
        )
        for index, invalid in enumerate(invalid_outputs):
            ledger = AtomicRemediationLedger()
            key = f"scope-{index}"
            digest = f"input-{index}"
            with self.subTest(output_type=type(invalid).__name__):
                with self.assertRaises(TypeError):
                    ledger.commit_once(
                        key,
                        digest,
                        lambda invalid=invalid: invalid,
                    )

                self.assertEqual(ledger.plan_count, 0)
                self.assertEqual(ledger.snapshot()["entries"], [])
                committed, replayed = ledger.commit_once(
                    key,
                    digest,
                    lambda: valid,
                )
                self.assertIs(committed, valid)
                self.assertFalse(replayed)
                self.assertEqual(ledger.plan_count, 1)

    def test_ledger_attests_exact_result_before_commit_and_allows_retry(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        valid = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        forged = RemediationResult(valid.plan, valid.decision)
        ledger = AtomicRemediationLedger()

        with self.assertRaises(ValueError):
            ledger.commit_once(
                "scope-forged",
                "input-forged",
                lambda: forged,
            )

        self.assertEqual(ledger.plan_count, 0)
        self.assertEqual(ledger.snapshot()["entries"], [])
        committed, replayed = ledger.commit_once(
            "scope-forged",
            "input-forged",
            lambda: valid,
        )
        self.assertIs(committed, valid)
        self.assertFalse(replayed)
        self.assertEqual(ledger.plan_count, 1)

    def test_ledger_ignores_exact_result_attestation_method_shadow(
        self,
    ) -> None:
        diagnosis_ledger, diagnosis = _committed_diagnosis()
        valid = _pipeline(
            diagnosis_ledger,
            AtomicRemediationLedger(),
            _policy(diagnosis),
        ).prepare(RemediationRequest(diagnosis))
        object.__setattr__(valid.decision, "status", "APPROVED")
        object.__setattr__(valid, "assert_attested", lambda: True)
        ledger = AtomicRemediationLedger()

        with self.assertRaises(ValueError):
            ledger.commit_once(
                "shadowed-result",
                "shadowed-input",
                lambda: valid,
            )
        self.assertEqual(ledger.plan_count, 0)


if __name__ == "__main__":
    unittest.main()
