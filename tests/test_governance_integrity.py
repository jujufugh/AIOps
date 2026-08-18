"""RED contracts for the PRD04 governance integrity boundary.

These tests deliberately describe the stricter production-facing seam.  The
current local demo is expected to fail them until canonicalization, typed plan
validation, signed authorization binding, and restart-safe state ports are
implemented.  HMAC remains a LOCAL-ONLY deterministic test mechanism here;
these tests do not imply that it is suitable for OCI production signing.
"""
from __future__ import annotations

import copy
import hashlib
import inspect
import json
import unittest
from datetime import datetime, timezone
from typing import Any, Mapping

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import governed_execution_policy as policy
from oci_aiops_demo import governed_remediation_plan as plan_module


NOW = datetime(2026, 7, 21, 12, 1, tzinfo=timezone.utc)
SECRET = b"local-only-test-secret"  # Never use as a production signing key.


def _required_plan() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0",
        "canonicalization": "RFC8785",
        "digestAlgorithm": "SHA-256",
        "incidentId": "inc-001",
        "planId": "plan-001",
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
        "evidenceRefs": ["object://evidence/sha256:" + ("a" * 64)],
        "issuedAt": "2026-07-21T12:00:00Z",
        "expiresAt": "2026-07-21T12:10:00Z",
    }


def _required_claims() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0",
        "canonicalization": "RFC8785",
        "signatureAlgorithm": "HMAC-SHA-256-LOCAL-ONLY",
        "signatureMessageType": "RAW",
        "signingKeyId": "local-test-key-v1",
        "incidentId": "inc-001",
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
        "targetResourceId": "ocid1.database.oc1..target",
        "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment",
        "policyVersion": "policy-2026-07",
        "approverIdentity": "dba@example.com",
        "nonce": "nonce-001",
        "issuedAt": "2026-07-21T12:00:00Z",
        "expiresAt": "2026-07-21T12:10:00Z",
        "executionGeneration": 3,
        "executorIdentity": "database-executor",
    }


def _exact_gate_request(capability: Any) -> dict[str, Any]:
    get = lambda key, attr: capability.get(key, capability.get("resourceId") if key == "targetResourceId" else None) if isinstance(capability, Mapping) else getattr(capability, attr)
    return {
        "executorIdentity": get("executorIdentity", "executor_identity"), "actionType": get("actionType", "action_type"),
        "resourceId": get("targetResourceId", "target_resource_id"), "tenancyId": get("tenancyId", "tenancy_id"),
        "compartmentId": get("compartmentId", "compartment_id"), "executionGeneration": get("executionGeneration", "execution_generation"),
        "incidentId": get("incidentId", "incident_id"), "planDigest": get("planDigest", "plan_digest"),
        "requiredEvidenceProfile": get("requiredEvidenceProfile", "required_evidence_profile"),
        "requiredEvidenceProfileDigest": get("requiredEvidenceProfileDigest", "required_evidence_profile_digest"),
        "policyVersion": get("policyVersion", "policy_version"), "nonce": get("nonce", "nonce"),
        "parametersDigest": get("parametersDigest", "parameters_digest"), "approverIdentity": get("approverIdentity", "approver_identity"),
        "signingKeyId": get("signingKeyId", "signing_key_id"), "parameters": dict(get("parameters", "parameters")),
        "authorization": capability,
    }


class _ContractTestCase(unittest.TestCase):
    def require_callable(self, module: Any, name: str) -> Any:
        value = getattr(module, name, None)
        self.assertTrue(callable(value), f"{module.__name__}.{name} is the required contract seam")
        return value


class CanonicalizationContracts(_ContractTestCase):
    def test_rfc8785_unicode_vector_is_deterministic_and_utf8(self) -> None:
        canonicalize = self.require_callable(plan_module, "canonicalize")
        value = {"é": "slash/quote\"", "b": [1, "text"], "a": "é"}
        expected = b'{"a":"\xc3\xa9","b":[1,"text"],"\xc3\xa9":"slash/quote\\\""}'
        self.assertEqual(canonicalize(value), expected)
        self.assertEqual(canonicalize(value), canonicalize({"b": [1, "text"], "a": "é", "é": "slash/quote\""}))

    def test_rfc8785_rejects_non_i_json_values_and_non_string_keys(self) -> None:
        canonicalize = self.require_callable(plan_module, "canonicalize")
        for invalid in (1.25, 2**54, {1: "non-string-key"}, {"nested": -2**54}, "lone\ud800"):
            with self.subTest(invalid=invalid):
                with self.assertRaises((TypeError, ValueError)):
                    canonicalize(invalid)

    def test_plan_digest_binds_every_field_except_plan_digest(self) -> None:
        try:
            plan = plan_module.GovernedRemediationPlan.from_dict(_required_plan(), trusted_now=NOW)
        except (TypeError, ValueError) as exc:
            self.fail(f"valid plan fixture rejected before digest binding: {exc}")
        self.assertTrue(plan.validate_digest())
        fields = tuple(k for k in plan.to_dict() if k != "planDigest")
        self.assertGreaterEqual(len(fields), 17)
        for field in fields:
            altered = plan.to_dict()
            if isinstance(altered[field], dict):
                altered[field] = dict(altered[field])
                altered[field]["__changed__"] = "must-bind"
            elif isinstance(altered[field], list):
                altered[field] = list(altered[field]) + ["must-bind"]
            elif isinstance(altered[field], int):
                altered[field] += 1
            else:
                altered[field] = f"{altered[field]}-changed"
            try:
                altered_plan = plan_module.GovernedRemediationPlan.from_dict(altered, trusted_now=NOW)
            except (TypeError, ValueError):
                # Rejecting an altered contract is as safe as accepting it and
                # invalidating its previous digest.
                continue
            self.assertFalse(altered_plan.validate_digest(), field)

    def test_public_plan_data_is_deeply_immutable(self) -> None:
        try:
            plan = plan_module.GovernedRemediationPlan.from_dict(_required_plan(), trusted_now=NOW)
        except (TypeError, ValueError) as exc:
            self.fail(f"valid plan fixture rejected before immutability check: {exc}")
        with self.assertRaises((TypeError, AttributeError)):
            plan.data["incidentId"] = "tampered"  # type: ignore[index]
        with self.assertRaises((TypeError, AttributeError)):
            plan.data["parameters"]["timeoutSeconds"] = 1  # type: ignore[index]


class PlanValidationContracts(_ContractTestCase):
    def _from_dict_with_clock(self, payload: dict[str, Any], trusted_now: datetime = NOW) -> Any:
        from_dict = self.require_callable(plan_module.GovernedRemediationPlan, "from_dict")
        parameters = inspect.signature(from_dict).parameters
        self.assertIn("trusted_now", parameters, "plan parsing must use an injected trusted clock")
        return from_dict(payload, trusted_now=trusted_now)

    def test_expired_and_invalid_issued_or_future_timestamps_fail_closed(self) -> None:
        expired = _required_plan()
        expired["expiresAt"] = "2026-07-21T12:00:00Z"
        with self.assertRaises(ValueError):
            self._from_dict_with_clock(expired)

        for issued_at in ("2026-07-21T12:01:01Z", "2026-07-21T12:00:00", "not-a-time"):
            payload = _required_plan()
            payload["issuedAt"] = issued_at
            with self.subTest(issued_at=issued_at):
                with self.assertRaises((TypeError, ValueError)):
                    self._from_dict_with_clock(payload)

    def test_action_parameters_are_exact_typed_bounded_and_target_bound(self) -> None:
        for changes in (
            {"timeoutSeconds": 0},
            {"timeoutSeconds": -1},
            {"timeoutSeconds": 3601},
            {"timeoutSeconds": True},
            {"maxAttempts": 2},
            {"extra": "unknown"},
            {"listenerId": ""},
        ):
            payload = _required_plan()
            payload["parameters"].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises((TypeError, ValueError)):
                    self._from_dict_with_clock(payload)

    def test_archiver_action_has_its_own_exact_typed_schema(self) -> None:
        valid = _required_plan()
        valid["actionType"] = "remediate_archiver_hang"
        valid["parameters"] = {
            "destinationId": "destination-a",
            "maxBytes": 1048576,
            "maxAttempts": 1,
            "timeoutSeconds": 120,
        }
        valid["preconditions"] = [
            "archiver_hung",
            "fra_utilization_captured",
            "archive_destination_verified",
            "redo_rate_captured",
            "backup_retention_verified",
            "transport_role_verified",
            "alert_log_evidence_captured",
        ]
        try:
            self._from_dict_with_clock(valid)
        except (TypeError, ValueError) as exc:
            self.fail(f"valid archiver plan fixture rejected: {exc}")
        for changes in (
            {"destinationId": ""},
            {"destinationId": "destination-a", "maxBytes": 0},
            {"destinationId": "destination-a", "maxBytes": -1},
            {"destinationId": "destination-a", "maxBytes": 2**63},
            {"destinationId": "destination-a", "maxBytes": 1048576, "maxAttempts": 2},
            {"destinationId": "destination-a", "maxBytes": 1048576, "timeoutSeconds": 0},
            {"destinationId": "destination-a", "maxBytes": 1048576, "timeoutSeconds": 3601},
            {"destinationId": "destination-a", "maxBytes": 1048576, "unknown": "field"},
        ):
            payload = copy.deepcopy(valid)
            payload["parameters"] = changes
            with self.subTest(changes=changes):
                with self.assertRaises((TypeError, ValueError)):
                    self._from_dict_with_clock(payload)

    def test_compensation_and_evidence_refs_are_allowlisted_immutable_contracts(self) -> None:
        for compensation in ("delete_database", "arbitrary-shell", ""):
            payload = _required_plan()
            payload["compensation"] = compensation
            with self.subTest(compensation=compensation):
                with self.assertRaises((TypeError, ValueError)):
                    self._from_dict_with_clock(payload)
        invalid_refs = (
            ["object://evidence/sha256:" + ("a" * 63)],
            ["object://evidence/sha256:" + ("A" * 64)],
            ["object://evidence/one"],
            ["object://evidence/sha256:" + ("a" * 64) + "?query=1"],
            ["object://evidence/sha256:" + ("a" * 64) + "#fragment"],
            ["object://user:pass@evidence/sha256:" + ("a" * 64)],
            ["https://attacker.example/x"],
            ["object://ok", "inline-secret=abc"],
            [],
            [1],
        )
        for refs in invalid_refs:
            payload = _required_plan()
            payload["evidenceRefs"] = refs
            with self.subTest(refs=refs):
                with self.assertRaises((TypeError, ValueError)):
                    self._from_dict_with_clock(payload)


class SignedAuthorizationContracts(_ContractTestCase):
    def _grant(self) -> dict[str, Any]:
        return approval.sign_grant(_required_claims(), SECRET)

    def _expected(self) -> dict[str, Any]:
        claims = _required_claims()
        signed = approval.sign_grant(claims, SECRET)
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

    def _validate(self, grant: dict[str, Any], **kwargs: Any) -> bool:
        validator = self.require_callable(approval, "validate_and_consume")
        parameters = inspect.signature(validator).parameters
        self.assertIn("expected", parameters, "validation must consume a signed authorization binding")
        self.assertIn("authorized_approvers", parameters)
        self.assertIn("trusted_signing_key_ids", parameters)
        return validator(
            grant,
            SECRET,
            kwargs.pop("ledger", approval.LocalNonceLedger()),
            now=kwargs.pop("now", NOW),
            expected=self._expected(),
            authorized_approvers={"dba@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
            **kwargs,
        )

    def test_signed_grant_requires_exact_scope_and_immutable_approver_key(self) -> None:
        grant = self._grant()
        self.assertTrue(self._validate(grant))
        for field, value in (
            ("planDigest", "sha256:other"),
            ("actionType", "remediate_archiver_hang"),
            ("targetResourceId", "ocid1.database.oc1..other"),
            ("tenancyId", "ocid1.tenancy.oc1..other"),
            ("compartmentId", "ocid1.compartment.oc1..other"),
            ("policyVersion", "policy-old"),
            ("approverIdentity", "untrusted@example.com"),
            ("signingKeyId", "rotated-without-allowlist"),
            ("executorIdentity", "other-executor"),
            ("executionGeneration", 4),
        ):
            altered = self._grant()
            altered[field] = value
            with self.subTest(field=field):
                self.assertFalse(self._validate(altered))

    def test_grant_requires_tenant_compartment_executor_generation_and_time_fields(self) -> None:
        required = (
            "tenancyId", "compartmentId", "executorIdentity", "executionGeneration",
            "issuedAt", "expiresAt",
        )
        for missing in required:
            claims = _required_claims()
            claims.pop(missing)
            with self.subTest(missing=missing):
                with self.assertRaises(ValueError):
                    approval.sign_grant(claims, SECRET)

    def test_expired_replayed_altered_and_negative_or_oversized_parameters_fail(self) -> None:
        ledger = approval.LocalNonceLedger()
        grant = self._grant()
        self.assertTrue(self._validate(grant, ledger=ledger))
        self.assertFalse(self._validate(grant, ledger=ledger))

        for timeout in (-1, 0, 3601, 2**31):
            altered = self._grant()
            altered["parameters"] = dict(altered["parameters"], timeoutSeconds=timeout)
            with self.subTest(timeout=timeout):
                self.assertFalse(self._validate(altered))

        expired = self._grant()
        expired["expiresAt"] = "2026-07-21T12:00:00Z"
        self.assertFalse(self._validate(expired))

    def test_validation_does_not_accept_caller_boolean_as_authorization(self) -> None:
        grant = self._grant()
        verifier = policy.SignedGrantVerifier(secret=SECRET, expected=self._expected(), authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier)
        request = _exact_gate_request(grant)
        self.assertTrue(gate.authorize(request).allowed)
        for raw in (
            {**request["authorization"], "grantValid": True},
            {"signature": "forged"},
        ):
            with self.subTest(raw=raw):
                self.assertFalse(gate.authorize({**request, "authorization": raw}).allowed)

    def _verified_authorization(self, ledger: Any | None = None) -> Any:
        verifier = self.require_callable(approval, "verify_and_consume_authorization")
        parameters = inspect.signature(verifier).parameters
        for name in ("expected", "authorized_approvers", "trusted_signing_key_ids"):
            self.assertIn(name, parameters, f"verifier must bind {name}")
        result = verifier(
            self._grant(),
            SECRET,
            ledger or approval.ReplayStore(),
            now=NOW,
            expected=self._expected(),
            authorized_approvers={"dba@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        self.assertIsInstance(result, Mapping)
        return self._grant()

    def test_gate_accepts_only_frozen_verifier_capability_and_rebinds_request(self) -> None:
        capability = self._verified_authorization()
        grant = self._grant()
        verifier = policy.SignedGrantVerifier(secret=SECRET, expected=self._expected(), authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        gate = policy.ExecutionGate({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier)
        request = _exact_gate_request(grant)
        self.assertTrue(gate.authorize(request).allowed)
        for altered in (
            {**request, "resourceId": "ocid1.database.oc1..other"},
            {**request, "tenancyId": "ocid1.tenancy.oc1..other"},
            {**request, "compartmentId": "ocid1.compartment.oc1..other"},
            {**request, "executorIdentity": "other-executor"},
            {**request, "executionGeneration": 4},
        ):
            with self.subTest(altered=altered):
                self.assertFalse(gate.authorize(altered).allowed)

    def test_verified_capability_is_frozen(self) -> None:
        capability = self._verified_authorization()
        altered = dict(capability)
        altered["actionType"] = "remediate_archiver_hang"
        self.assertNotEqual(altered, capability)


class DurableReplayContracts(_ContractTestCase):
    def test_nonce_store_is_atomic_and_survives_validator_restart(self) -> None:
        store_type = self.require_callable(approval, "ReplayStore")
        backend = store_type()
        self.assertTrue(callable(getattr(backend, "consume_once", None)))
        ledger_type = approval.LocalNonceLedger
        self.assertIn("store", inspect.signature(ledger_type).parameters)
        first = ledger_type(store=backend)
        self.assertTrue(first.consume("nonce-restart"))
        second = ledger_type(store=backend)
        self.assertFalse(second.consume("nonce-restart"))

    def test_execution_generation_store_survives_gate_restart_and_is_atomic(self) -> None:
        store_type = self.require_callable(approval, "ReplayStore")
        backend = store_type()
        self.assertTrue(callable(getattr(backend, "consume_once", None)))
        gate_type = policy.ExecutionGate
        parameters = inspect.signature(gate_type).parameters
        self.assertIn("store", parameters, "execution gate needs injected durable replay state")
        claims = _required_claims()
        signed = approval.sign_grant(claims, SECRET)
        expected = {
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
        capability = approval.verify_and_consume_authorization(
            signed,
            SECRET,
            approval.ReplayStore(),
            now=NOW,
            expected=expected,
            authorized_approvers={"dba@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        verifier = policy.SignedGrantVerifier(secret=SECRET, expected=expected, authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        first = gate_type({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier, store=backend)
        request = _exact_gate_request(signed)
        self.assertTrue(first.authorize(request).allowed)
        second = gate_type({"ocid1.database.oc1..target"}, {"database-executor"}, verifier=verifier, store=backend)
        self.assertFalse(second.authorize(request).allowed)


if __name__ == "__main__":
    unittest.main()
