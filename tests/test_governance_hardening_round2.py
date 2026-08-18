"""RED contracts for the second governance-hardening pass.

These tests exercise the local-only verifier/gate boundary.  They deliberately
fail against implementations that derive replay markers from caller input,
accept forged capability objects, or allow plan parsing to use an implicit
clock / unverified digest.
"""
from __future__ import annotations

import copy
import dataclasses
import pickle
import unittest
from datetime import datetime, timezone
from typing import Any, Mapping

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import governed_execution_policy as policy
from oci_aiops_demo import governed_remediation_plan as plan_module


NOW = datetime(2026, 7, 21, 12, 1, tzinfo=timezone.utc)
SECRET = b"local-only-test-secret"


def _claims() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0",
        "canonicalization": "RFC8785",
        "signatureAlgorithm": "HMAC-SHA-256-LOCAL-ONLY",
        "signatureMessageType": "RAW",
        "signingKeyId": "local-test-key-v1",
        "incidentId": "inc-001",
        "planDigest": "sha256:" + "b" * 64,
        "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64,
        "actionType": "restart_database_listener",
        "parameters": {
            "listenerId": "listener-a",
            "serviceName": "orders-service",
            "scope": "client",
            "maxAttempts": 1,
            "timeoutSeconds": 120,
        },
        "targetResourceId": "ocid1.database.oc1..target",
        "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment",
        "policyVersion": "policy-2026-07",
        "approverIdentity": "dba@example.com",
        "nonce": "nonce-round2",
        "issuedAt": "2026-07-21T12:00:00Z",
        "expiresAt": "2026-07-21T12:10:00Z",
        "executionGeneration": 3,
        "executorIdentity": "database-executor",
    }


def _expected() -> dict[str, Any]:
    signed = approval.sign_grant(_claims(), SECRET)
    return {
        key: signed[key]
        for key in (
            "incidentId", "planDigest", "requiredEvidenceProfile",
            "requiredEvidenceProfileDigest", "actionType", "parameters",
            "parametersDigest", "targetResourceId", "tenancyId",
            "compartmentId", "policyVersion", "executorIdentity",
            "executionGeneration", "approverIdentity", "signingKeyId",
            "nonce",
        )
    }


def _grant() -> dict[str, Any]:
    return approval.sign_grant(_claims(), SECRET)


def _verifier(grant: dict[str, Any]) -> policy.SignedGrantVerifier:
    return policy.SignedGrantVerifier(
        secret=SECRET, expected=_expected(),
        authorized_approvers=frozenset({"dba@example.com"}),
        trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW,
    )


def _request(grant: Mapping[str, Any], execution_key: str = "caller-key-a") -> dict[str, Any]:
    return {
        "executorIdentity": "database-executor",
        "actionType": "restart_database_listener",
        "resourceId": "ocid1.database.oc1..target",
        "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment",
        "executionGeneration": 3,
        "incidentId": grant["incidentId"], "planDigest": grant["planDigest"],
        "requiredEvidenceProfile": grant["requiredEvidenceProfile"],
        "requiredEvidenceProfileDigest": grant["requiredEvidenceProfileDigest"],
        "policyVersion": grant["policyVersion"], "nonce": grant["nonce"],
        "parametersDigest": grant["parametersDigest"],
        "approverIdentity": grant["approverIdentity"], "signingKeyId": grant["signingKeyId"],
        "parameters": _claims()["parameters"],
        "authorization": grant,
    }


class ReplayBindingContracts(unittest.TestCase):
    def test_one_capability_cannot_authorize_twice_by_changing_caller_key(self) -> None:
        grant = _grant()
        backend = approval.ReplayStore()
        gate_one = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=_verifier(grant), store=backend)
        self.assertTrue(gate_one.authorize(_request(grant, "caller-key-a")).allowed)

        # A reconstructed gate and a different caller-controlled key must not
        # turn the same immutable capability into a second execution.
        gate_two = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=_verifier(grant), store=backend)
        decision = gate_two.authorize(_request(grant, "caller-key-b"))
        self.assertFalse(decision.allowed)


class CapabilityForgeryContracts(unittest.TestCase):
    def _forged_variants(self, valid: Mapping[str, Any]) -> list[dict[str, Any]]:
        variants = [dict(valid), dict(valid), dict(valid), dict(valid)]
        variants[0]["signature"] = "forged-proof"
        variants[1].pop("signature", None)
        variants[2]["executionGeneration"] = 99
        variants[3]["nonce"] = "forged-nonce"
        return variants

    def test_forged_capabilities_are_denied_without_consuming_legitimate_marker(self) -> None:
        valid = _grant()
        for forged in self._forged_variants(valid):
            with self.subTest(forged_type=type(forged).__name__):
                backend = approval.ReplayStore()
                gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=_verifier(valid), store=backend)
                self.assertFalse(gate.authorize(_request(forged)).allowed)
                # The legitimate capability must still be able to consume the
                # same marker: rejection must precede replay-state mutation.
                self.assertTrue(gate.authorize(_request(valid)).allowed)


def _plan() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0", "canonicalization": "RFC8785", "digestAlgorithm": "SHA-256",
        "incidentId": "inc-001", "planId": "plan-001", "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64, "actionType": "restart_database_listener",
        "parameters": {"listenerId": "listener-a", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120},
        "target": {"tenancyId": "ocid1.tenancy.oc1..tenant", "compartmentId": "ocid1.compartment.oc1..compartment", "resourceId": "ocid1.database.oc1..target", "resourceType": "database"},
        "preconditions": [
            "listener_down", "maintenance_suppression_cleared",
            "resource_identity_verified", "redundancy_verified",
            "service_registration_captured",
        ], "expectedOutcome": "probe succeeds",
        "blastRadius": {"maxListeners": 1, "maxResources": 1}, "retryLimit": 0,
        "compensation": "stop_and_escalate", "policyVersion": "policy-2026-07",
        "evidenceRefs": ["object://evidence/sha256:" + "a" * 64],
        "issuedAt": "2026-07-21T12:00:00Z", "expiresAt": "2026-07-21T12:10:00Z",
    }


class PlanClockAndDigestContracts(unittest.TestCase):
    def test_plan_requires_explicit_trusted_clock_and_rejects_expired_or_future_without_bypass(self) -> None:
        with self.assertRaises((TypeError, ValueError)):
            plan_module.GovernedRemediationPlan.from_dict(_plan())
        naive = _plan()
        with self.assertRaises((TypeError, ValueError)):
            plan_module.GovernedRemediationPlan.from_dict(naive, trusted_now=datetime(2026, 7, 21, 12, 1))
        expired = _plan()
        expired["expiresAt"] = "2026-07-21T12:00:00Z"
        with self.assertRaises(ValueError):
            plan_module.GovernedRemediationPlan.from_dict(expired, trusted_now=NOW)
        future_issued = _plan()
        future_issued["issuedAt"] = "2026-07-21T12:02:00Z"
        with self.assertRaises((TypeError, ValueError)):
            plan_module.GovernedRemediationPlan.from_dict(future_issued, trusted_now=NOW)

    def test_declared_plan_digest_must_equal_computed_digest(self) -> None:
        valid = plan_module.GovernedRemediationPlan.from_dict(_plan(), trusted_now=NOW)
        declared = valid.to_dict()
        declared["planDigest"] = valid.plan_digest
        self.assertTrue(plan_module.GovernedRemediationPlan.from_dict(declared, trusted_now=NOW).validate_digest())
        declared["planDigest"] = "sha256:" + "d" * 64
        with self.assertRaises((TypeError, ValueError)):
            plan_module.GovernedRemediationPlan.from_dict(declared, trusted_now=NOW)


if __name__ == "__main__":
    unittest.main()
