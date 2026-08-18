from __future__ import annotations

import unittest
from datetime import datetime, timezone
from typing import Any

from oci_aiops_demo.governed_approval import (
    ReplayStore,
    sign_grant,
)
from oci_aiops_demo.governed_execution_policy import ExecutionGate, SignedGrantVerifier


NOW = datetime(2026, 7, 21, 12, 1, tzinfo=timezone.utc)
SECRET = b"x" * 32
EXPECTED_FIELDS = (
    "incidentId",
    "planDigest",
    "requiredEvidenceProfile",
    "requiredEvidenceProfileDigest",
    "actionType",
    "parameters",
    "parametersDigest",
    "targetResourceId",
    "tenancyId",
    "compartmentId",
    "policyVersion",
    "executorIdentity",
    "executionGeneration",
    "approverIdentity",
    "signingKeyId",
    "nonce",
)


class ExecutionGateTests(unittest.TestCase):
    def claims(self) -> dict[str, Any]:
        return {
            "incidentId": "i-1",
            "planDigest": "sha256:" + ("b" * 64),
            "requiredEvidenceProfile": "listener-v1",
            "requiredEvidenceProfileDigest": "sha256:" + ("c" * 64),
            "actionType": "restart_database_listener",
            "parameters": {
                "listenerId": "listener-a",
                "serviceName": "orders-service",
                "scope": "client",
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            },
            "targetResourceId": "ocid1.database.oc1..x",
            "tenancyId": "ocid1.tenancy.oc1..tenant",
            "compartmentId": "ocid1.compartment.oc1..compartment",
            "policyVersion": "policy-1",
            "approverIdentity": "dba@example.com",
            "nonce": "n-1",
            "issuedAt": "2026-07-21T12:00:00Z",
            "expiresAt": "2026-07-21T12:10:00Z",
            "executionGeneration": 1,
            "executorIdentity": "database-executor",
        }

    def grant(self) -> dict[str, Any]:
        return sign_grant(self.claims(), SECRET)

    def gate(
        self,
        grant: dict[str, Any],
        *,
        store: ReplayStore | None = None,
    ) -> ExecutionGate:
        return ExecutionGate(
            {"ocid1.database.oc1..x"}, {"database-executor"},
            verifier=SignedGrantVerifier(
                secret=SECRET,
                expected={key: grant[key] for key in EXPECTED_FIELDS},
                authorized_approvers=frozenset({"dba@example.com"}),
                trusted_signing_key_ids=frozenset({"local-test-key-v1"}),
                trusted_now=NOW,
            ),
            store=store,
        )

    def request(self, **overrides: Any) -> dict[str, Any]:
        grant = self.grant()
        request = {
            "executorIdentity": "database-executor",
            "actionType": "restart_database_listener",
            "resourceId": "ocid1.database.oc1..x",
            "tenancyId": "ocid1.tenancy.oc1..tenant",
            "compartmentId": "ocid1.compartment.oc1..compartment",
            "executionGeneration": 1,
            "requiredEvidenceProfile": "listener-v1",
            "requiredEvidenceProfileDigest": "sha256:" + ("c" * 64),
            "policyVersion": "policy-1",
            "nonce": "n-1",
            "planDigest": "sha256:" + ("b" * 64),
            "incidentId": "i-1",
            "parametersDigest": grant["parametersDigest"],
            "approverIdentity": "dba@example.com",
            "signingKeyId": "local-test-key-v1",
            "parameters": {
                "listenerId": "listener-a",
                "serviceName": "orders-service",
                "scope": "client",
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            },
            "authorization": grant,
        }
        request.update(overrides)
        return request

    def test_default_deny_allows_one_exact_listener_execution_once(self) -> None:
        grant = self.grant()
        gate = self.gate(grant)
        request = self.request(authorization=grant)
        self.assertTrue(gate.authorize(request).allowed)
        self.assertFalse(gate.authorize(request).allowed)

    def test_rejects_unsafe_actions_parameters_identity_or_target(self) -> None:
        for overrides in (
            {"actionType": "generic-sql"},
            {"parameters": {"sql": "select 1"}},
            {"executorIdentity": "planner"},
            {"resourceId": "ocid1.database.oc1..other"},
            {"tenancyId": "ocid1.tenancy.oc1..other"},
            {"compartmentId": "ocid1.compartment.oc1..other"},
            {"executionGeneration": 2},
        ):
            with self.subTest(overrides=overrides):
                grant = self.grant()
                gate = self.gate(grant)
                self.assertFalse(gate.authorize(self.request(authorization=grant, **overrides)).allowed)

    def test_caller_boolean_or_raw_signed_mapping_never_authorizes(self) -> None:
        raw = self.grant()
        for authorization in ({"signature": "forged"}, True, None):
            with self.subTest(authorization=authorization):
                gate = self.gate(raw)
                self.assertFalse(
                    gate.authorize(
                        self.request(authorization=authorization, grantValid=True)
                    ).allowed
                )

    def test_exact_raw_signed_mapping_authorizes_only_with_trusted_persisted_bindings(self) -> None:
        grant = self.grant()
        self.assertTrue(self.gate(grant).authorize(self.request(authorization=grant)).allowed)
        altered = dict(grant)
        altered["nonce"] = "attacker-nonce"
        self.assertFalse(self.gate(grant).authorize(self.request(authorization=altered)).allowed)

    def test_outer_request_mismatch_does_not_burn_valid_authorization(self) -> None:
        grant = self.grant()
        gate = self.gate(grant)
        mismatched = self.request(
            authorization=grant,
            tenancyId="ocid1.tenancy.oc1..wrong",
        )
        self.assertFalse(gate.authorize(mismatched).allowed)
        self.assertTrue(
            gate.authorize(self.request(authorization=grant)).allowed
        )

    def test_different_nonces_cannot_repeat_one_execution_generation(self) -> None:
        store = ReplayStore()
        first = self.grant()
        first_gate = self.gate(first, store=store)
        self.assertTrue(
            first_gate.authorize(self.request(authorization=first)).allowed
        )

        second_claims = self.claims()
        second_claims["nonce"] = "n-2"
        second = sign_grant(second_claims, SECRET)
        second_gate = self.gate(second, store=store)
        second_request = self.request(
            authorization=second,
            nonce="n-2",
        )
        self.assertFalse(second_gate.authorize(second_request).allowed)


if __name__ == "__main__":
    unittest.main()
