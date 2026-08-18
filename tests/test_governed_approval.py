from __future__ import annotations

import unittest
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any

from oci_aiops_demo.governed_approval import (
    LocalNonceLedger,
    sign_grant,
    validate_and_consume,
)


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


class GovernedApprovalTests(unittest.TestCase):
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

    def expected(self, grant: dict[str, Any]) -> dict[str, Any]:
        return {key: grant[key] for key in EXPECTED_FIELDS}

    def validate(
        self,
        grant: dict[str, Any],
        ledger: LocalNonceLedger,
        *,
        now: datetime = NOW,
    ) -> bool:
        return validate_and_consume(
            grant,
            SECRET,
            ledger,
            now=now,
            expected=self.expected(grant),
            authorized_approvers={"dba@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )

    def test_grant_binds_schema_algorithm_keyversion_and_every_claim_once(self) -> None:
        grant = sign_grant(self.claims(), SECRET)
        ledger = LocalNonceLedger()
        self.assertTrue(self.validate(grant, ledger))
        self.assertFalse(self.validate(grant, ledger))

        altered = dict(grant)
        altered["actionType"] = "remediate_archiver_hang"
        self.assertFalse(self.validate(altered, LocalNonceLedger()))

    def test_listener_grant_binds_the_plan_service_identity(self) -> None:
        claims = self.claims()

        grant = sign_grant(claims, SECRET)

        self.assertTrue(self.validate(grant, LocalNonceLedger()))

    def test_listener_service_change_requires_signature_and_detached_match(
        self,
    ) -> None:
        original_grant = sign_grant(self.claims(), SECRET)
        original_expected = self.expected(original_grant)

        unsigned_change = deepcopy(original_grant)
        unsigned_change["parameters"]["serviceName"] = "billing-service"
        self.assertFalse(
            validate_and_consume(
                unsigned_change,
                SECRET,
                LocalNonceLedger(),
                now=NOW,
                expected=original_expected,
                authorized_approvers={"dba@example.com"},
                trusted_signing_key_ids={"local-test-key-v1"},
            )
        )

        changed_claims = self.claims()
        changed_claims["parameters"]["serviceName"] = "billing-service"
        resigned_change = sign_grant(changed_claims, SECRET)
        self.assertFalse(
            validate_and_consume(
                resigned_change,
                SECRET,
                LocalNonceLedger(),
                now=NOW,
                expected=original_expected,
                authorized_approvers={"dba@example.com"},
                trusted_signing_key_ids={"local-test-key-v1"},
            )
        )

    def test_expired_or_bad_parameter_digest_is_rejected(self) -> None:
        grant = sign_grant(self.claims(), SECRET)
        self.assertFalse(
            self.validate(
                grant,
                LocalNonceLedger(),
                now=datetime(2026, 7, 21, 12, 11, tzinfo=timezone.utc),
            )
        )
        altered = dict(grant)
        altered["parametersDigest"] = "sha256:" + ("d" * 64)
        self.assertFalse(self.validate(altered, LocalNonceLedger()))


if __name__ == "__main__":
    unittest.main()
