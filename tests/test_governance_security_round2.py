"""RED contracts for the deferred governance security findings.

These tests are intentionally local-only.  They describe the stricter verifier,
plan-ingress, and execution-gate boundary required before any mutating adapter
can be considered safe.  The current implementation is expected to fail a
number of these contracts until the corresponding hardening is implemented.
"""
from __future__ import annotations

import copy
import unittest
from datetime import datetime, timezone
from typing import Any

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import governed_execution_policy as policy
from oci_aiops_demo import governed_remediation_plan as plan_module


NOW = datetime(2026, 7, 21, 12, 1, tzinfo=timezone.utc)
SECRET = b"local-only-test-secret"


def _claims(nonce: str = "nonce-security-round2") -> dict[str, Any]:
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
        "nonce": nonce,
        "issuedAt": "2026-07-21T12:00:00Z",
        "expiresAt": "2026-07-21T12:10:00Z",
        "executionGeneration": 3,
        "executorIdentity": "database-executor",
    }


_SECURITY_FIELDS = (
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


def _expected(claims: dict[str, Any]) -> dict[str, Any]:
    signed = approval.sign_grant(claims, SECRET)
    return {key: signed[key] for key in _SECURITY_FIELDS}


def _grant(nonce: str = "nonce-security-round2") -> dict[str, Any]:
    return approval.sign_grant(_claims(nonce), SECRET)


class ExactAuthorizationBindingContracts(unittest.TestCase):
    def _verify(
        self,
        grant: dict[str, Any],
        ledger: approval.ReplayStore,
        *,
        expected: dict[str, Any] | None,
        approvers: set[str] | None = None,
        keys: set[str] | None = None,
    ) -> Any:
        return approval.verify_and_consume_authorization(
            grant,
            SECRET,
            ledger,
            now=NOW,
            expected=expected,
            authorized_approvers=approvers,
            trusted_signing_key_ids=keys,
        )

    def test_expected_bindings_are_complete_exact_and_rejections_do_not_consume_nonce(self) -> None:
        claims = _claims()
        expected = _expected(claims)

        # Every omitted expected field is a verifier configuration error, not
        # an instruction to skip that security binding.
        for missing in _SECURITY_FIELDS:
            partial = dict(expected)
            partial.pop(missing)
            ledger = approval.ReplayStore()
            with self.subTest(missing_expected=missing):
                with self.assertRaises((TypeError, ValueError)):
                    self._verify(_grant(), ledger, expected=partial, approvers={"dba@example.com"}, keys={"local-test-key-v1"})
                # A rejected attempt must not burn the legitimate nonce.
                self._verify(_grant(), ledger, expected=expected, approvers={"dba@example.com"}, keys={"local-test-key-v1"})

        extra = dict(expected, unexpectedBinding="must-not-be-ignored")
        ledger = approval.ReplayStore()
        with self.assertRaises((TypeError, ValueError)):
            self._verify(_grant(), ledger, expected=extra, approvers={"dba@example.com"}, keys={"local-test-key-v1"})
        self._verify(_grant(), ledger, expected=expected, approvers={"dba@example.com"}, keys={"local-test-key-v1"})

    def test_grant_key_set_and_allowlists_are_fail_closed_before_nonce_consumption(self) -> None:
        expected = _expected(_claims())
        # The signature covers the extra member, so this specifically tests
        # exact claim-set validation rather than signature failure handling.
        grant_with_extra = approval.sign_grant({**_claims(), "unexpectedGrantField": "x"}, SECRET)
        ledger = approval.ReplayStore()
        with self.assertRaises((TypeError, ValueError)):
            self._verify(grant_with_extra, ledger, expected=expected, approvers={"dba@example.com"}, keys={"local-test-key-v1"})
        self._verify(_grant(), ledger, expected=expected, approvers={"dba@example.com"}, keys={"local-test-key-v1"})

        for approvers, keys in (
            (None, {"local-test-key-v1"}),
            ({"dba@example.com"}, None),
            (set(), {"local-test-key-v1"}),
            ({"dba@example.com"}, set()),
        ):
            ledger = approval.ReplayStore()
            with self.subTest(approvers=approvers, keys=keys):
                with self.assertRaises((TypeError, ValueError)):
                    self._verify(_grant(), ledger, expected=expected, approvers=approvers, keys=keys)
                self._verify(_grant(), ledger, expected=expected, approvers={"dba@example.com"}, keys={"local-test-key-v1"})


def _plan() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0",
        "canonicalization": "RFC8785",
        "digestAlgorithm": "SHA-256",
        "incidentId": "inc-001",
        "planId": "plan-001",
        "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64,
        "actionType": "restart_database_listener",
        "parameters": {"listenerId": "listener-a", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120},
        "target": {
            "tenancyId": "ocid1.tenancy.oc1..tenant",
            "compartmentId": "ocid1.compartment.oc1..compartment",
            "resourceId": "ocid1.database.oc1..target",
            "resourceType": "database",
        },
        "preconditions": [
            "listener_down",
            "maintenance_suppression_cleared",
            "resource_identity_verified",
            "redundancy_verified",
            "service_registration_captured",
        ],
        "expectedOutcome": "probe succeeds",
        "blastRadius": {"maxListeners": 1, "maxResources": 1},
        "retryLimit": 0,
        "compensation": "stop_and_escalate",
        "policyVersion": "policy-2026-07",
        "evidenceRefs": ["object://evidence/sha256:" + "a" * 64],
        "issuedAt": "2026-07-21T12:00:00Z",
        "expiresAt": "2026-07-21T12:10:00Z",
    }


class ExactPlanSchemaAndContentContracts(unittest.TestCase):
    def test_benign_outcome_and_exact_action_preconditions_remain_supported(self) -> None:
        payload = _plan()
        payload["expectedOutcome"] = "listener probe succeeds and service remains available"
        parsed = plan_module.GovernedRemediationPlan.from_dict(payload, trusted_now=NOW)
        self.assertEqual(parsed.to_dict()["expectedOutcome"], payload["expectedOutcome"])
        self.assertEqual(parsed.to_dict()["preconditions"], payload["preconditions"])

    def test_unknown_top_level_and_nested_fields_are_rejected(self) -> None:
        variants: list[tuple[str, dict[str, Any]]] = []
        top = _plan(); top["debug"] = "must-not-persist"; variants.append(("top-level", top))
        target = _plan(); target["target"]["extra"] = "unknown"; variants.append(("target", target))
        blast = _plan(); blast["blastRadius"]["maxCpu"] = 1; variants.append(("blastRadius", blast))
        params = _plan(); params["parameters"]["extra"] = "unknown"; variants.append(("parameters", params))
        for name, payload in variants:
            with self.subTest(field=name):
                with self.assertRaises((TypeError, ValueError)):
                    plan_module.GovernedRemediationPlan.from_dict(payload, trusted_now=NOW)

    def test_secret_bearing_free_text_and_unknown_secret_fields_never_persist_or_leak(self) -> None:
        cases = (
            ("jdbc", "jdbc:oracle:thin:scott/tiger@dbhost:1521/ORCL"),
            ("oracle-uri", "oracle://scott:tiger@dbhost/service"),
            ("connect-string", "scott/tiger@dbhost:1521/ORCL"),
            ("passphrase", "passphrase = super-secret-canary"),
            ("auth-token", "auth-token: super-secret-canary"),
            ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.signature"),
            ("raw-log", "2026-07-21 ORA-00600 trace_id=secret-canary"),
            ("raw-sql", "SELECT password FROM dba_users -- secret-canary"),
            ("raw-trace", "Traceback (most recent call last): secret-canary"),
            ("raw-diagnostic", "diagnostic dump: secret-canary"),
        )
        for name, secret_text in cases:
            for field in ("expectedOutcome", "preconditions"):
                payload = _plan()
                payload[field] = [secret_text] if field == "preconditions" else secret_text
                with self.subTest(case=name, field=field):
                    with self.assertRaises((TypeError, ValueError)) as raised:
                        plan_module.GovernedRemediationPlan.from_dict(payload, trusted_now=NOW)
                    self.assertNotIn("secret-canary", str(raised.exception))

        for field_name, location in (
            ("password", "top-level"),
            ("apiToken", "target"),
            ("secret", "parameters"),
        ):
            payload = _plan()
            if location == "top-level":
                payload[field_name] = "secret-canary"
            else:
                payload[location][field_name] = "secret-canary"
            with self.subTest(field=field_name):
                with self.assertRaises((TypeError, ValueError)) as raised:
                    plan_module.GovernedRemediationPlan.from_dict(payload, trusted_now=NOW)
                self.assertNotIn("secret-canary", str(raised.exception))


def _capability(nonce: str = "nonce-security-round2") -> dict[str, Any]:
    return _grant(nonce)


def _request(capability: Any) -> dict[str, Any]:
    return {
        "executorIdentity": "database-executor",
        "actionType": "restart_database_listener",
        "resourceId": "ocid1.database.oc1..target",
        "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment",
        "executionGeneration": 3,
        "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64,
        "policyVersion": "policy-2026-07",
        "nonce": "nonce-security-round2",
        "incidentId": capability["incidentId"], "planDigest": capability["planDigest"],
        "parametersDigest": capability["parametersDigest"], "approverIdentity": capability["approverIdentity"],
        "signingKeyId": capability["signingKeyId"],
        "parameters": _claims()["parameters"],
        "authorization": capability,
    }


class CapabilityBindingContracts(unittest.TestCase):
    def test_gate_binds_profile_digest_policy_and_nonce_and_rejects_alterations(self) -> None:
        capability = _capability()
        gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=policy.SignedGrantVerifier(secret=SECRET, expected=_expected(_claims()), authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW), store=approval.ReplayStore())
        request = _request(capability)
        self.assertTrue(gate.authorize(request).allowed)

        for field, altered in (
            ("requiredEvidenceProfileDigest", "sha256:" + "d" * 64),
            ("policyVersion", "policy-old"),
            ("nonce", "nonce-other"),
        ):
            fresh = _capability()
            changed = _request(fresh)
            changed[field] = altered
            with self.subTest(field=field):
                self.assertFalse(gate.authorize(changed).allowed)

    def test_altered_capability_state_is_denied_without_consuming_legitimate_marker(self) -> None:
        valid = _capability()
        backend = approval.ReplayStore()
        verifier = policy.SignedGrantVerifier(secret=SECRET, expected=_expected(_claims()), authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier, store=backend)
        for field, altered in (
            ("requiredEvidenceProfileDigest", "sha256:" + "d" * 64),
            ("policyVersion", "policy-old"), ("nonce", "nonce-other"),
        ):
            forged = dict(valid); forged[field] = altered
            with self.subTest(field=field):
                self.assertFalse(gate.authorize(_request(forged)).allowed)
                # Rejection must happen before consuming the valid execution
                # marker, so the untouched verifier capability still works.
                self.assertTrue(gate.authorize(_request(valid)).allowed)
                # A fresh backend is required for the next field's marker.
                backend = approval.ReplayStore()
                gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier, store=backend)


if __name__ == "__main__":
    unittest.main()
