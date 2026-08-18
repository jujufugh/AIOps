"""RED contracts for the independent round-three correctness review.

These tests are deliberately local-only.  They specify the missing trust,
durability, and configuration invariants without changing production code.
"""
from __future__ import annotations

import dataclasses
import inspect
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import governed_execution_policy as policy
from oci_aiops_demo import governed_remediation_plan as plan_module
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo import state
from oci_aiops_demo.orchestrator import AIOpsOrchestrator


ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 7, 30, 12, 1, tzinfo=timezone.utc)
SECRET = b"round-three-local-test-secret-32-bytes!!"


def _claims(nonce: str = "round3-nonce") -> dict[str, Any]:
    return {
        "incidentId": "incident-round3",
        "planDigest": "sha256:" + "b" * 64,
        "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64,
        "actionType": "restart_database_listener",
        "parameters": {"listenerId": "listener-a", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120},
        "targetResourceId": "ocid1.database.oc1..target",
        "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment",
        "policyVersion": "policy-round3",
        "approverIdentity": "dba@example.com",
        "nonce": nonce,
        "issuedAt": "2026-07-30T12:00:00Z",
        "expiresAt": "2026-07-30T12:10:00Z",
        "executionGeneration": 1,
        "executorIdentity": "database-executor",
    }


def _expected_full(claims: dict[str, Any]) -> dict[str, Any]:
    return {key: claims[key] for key in (
        "incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest",
        "actionType", "parameters", "targetResourceId", "tenancyId", "compartmentId",
        "policyVersion", "executorIdentity", "executionGeneration", "approverIdentity",
        "signingKeyId", "nonce",
    )} | {"parametersDigest": "sha256:" + __import__("hashlib").sha256(
        __import__("oci_aiops_demo.canonical_json", fromlist=["canonicalize"]).canonicalize(claims["parameters"])
    ).hexdigest()}


def _capability(nonce: str = "round3-nonce") -> Any:
    return approval.sign_grant(_claims(nonce), SECRET)


def _gate_request(capability: Any, **overrides: Any) -> dict[str, Any]:
    request = {
        "executorIdentity": "database-executor", "actionType": "restart_database_listener",
        "resourceId": "ocid1.database.oc1..target", "tenancyId": "ocid1.tenancy.oc1..tenant",
        "compartmentId": "ocid1.compartment.oc1..compartment", "executionGeneration": 1,
        "parameters": dict(capability["parameters"]), "authorization": capability,
        "incidentId": capability["incidentId"], "planDigest": capability["planDigest"],
        "requiredEvidenceProfile": capability["requiredEvidenceProfile"],
        "requiredEvidenceProfileDigest": capability["requiredEvidenceProfileDigest"],
        "policyVersion": capability["policyVersion"], "nonce": capability["nonce"],
        "parametersDigest": capability["parametersDigest"], "approverIdentity": capability["approverIdentity"],
        "signingKeyId": capability["signingKeyId"],
    }
    request.update(overrides)
    return request


def _plan(action: str = "restart_database_listener", preconditions: list[str] | None = None) -> dict[str, Any]:
    params = ({"listenerId": "listener-a", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120}
              if action == "restart_database_listener" else
              {"destinationId": "dest-a", "maxBytes": 1024, "maxAttempts": 1, "timeoutSeconds": 120})
    return {
        "schemaVersion": "1.0", "canonicalization": "RFC8785", "digestAlgorithm": "SHA-256",
        "incidentId": "incident-round3", "planId": "plan-round3", "requiredEvidenceProfile": "listener-v1",
        "requiredEvidenceProfileDigest": "sha256:" + "c" * 64, "actionType": action, "parameters": params,
        "target": {"tenancyId": "ocid1.tenancy.oc1..tenant", "compartmentId": "ocid1.compartment.oc1..compartment",
                    "resourceId": "ocid1.database.oc1..target", "resourceType": "database"},
        "preconditions": preconditions if preconditions is not None else [
            "listener_down", "maintenance_suppression_cleared",
            "resource_identity_verified", "redundancy_verified",
            "service_registration_captured",
        ],
        "expectedOutcome": "probe succeeds", "blastRadius": {"maxListeners": 1, "maxResources": 1},
        "retryLimit": 0, "compensation": "stop_and_escalate", "policyVersion": "policy-round3",
        "evidenceRefs": ["object://evidence/sha256:" + "a" * 64],
        "issuedAt": "2026-07-30T12:00:00Z", "expiresAt": "2026-07-30T12:10:00Z",
    }


class ReviewHighsRound3Tests(unittest.TestCase):
    def test_resume_cannot_accept_legacy_approval_grant_or_service(self) -> None:
        params = set(inspect.signature(__import__("oci_aiops_demo.orchestrator", fromlist=["AIOpsOrchestrator"]).AIOpsOrchestrator.resume_with_approval).parameters)
        self.assertNotIn("grant", params)
        self.assertNotIn("approval_service", params)
        self.assertTrue({"authorization", "execution_gate", "replay_store"}.issubset(params))

    def test_scoped_store_uses_conditional_backend_across_reconstructed_proxies(self) -> None:
        class Backend:
            durable = True

            def __init__(self):
                self.calls: list[str] = []
                self.inner = state.InMemoryWorkflowBackend()

            def conditional_get(self, *args, **kwargs):
                self.calls.append("get")
                return self.inner.conditional_get(*args, **kwargs)

            def conditional_reserve(self, *args, **kwargs):
                self.calls.append("reserve")
                return self.inner.conditional_reserve(*args, **kwargs)

            def conditional_renew(self, *args, **kwargs):
                self.calls.append("renew")
                return self.inner.conditional_renew(*args, **kwargs)

            def conditional_put(self, *args, **kwargs):
                self.calls.append("put")
                return self.inner.conditional_put(*args, **kwargs)

            def conditional_release(self, *args, **kwargs):
                self.calls.append("release")
                return self.inner.conditional_release(*args, **kwargs)

        backend = Backend()
        scope = state.WorkflowScope("tenant", "compartment", "producer", "resource", "event")
        clock = [100.0]
        first = state.ScopedWorkflowStore(backend=backend, clock=lambda: clock[0])
        second = state.ScopedWorkflowStore(backend=backend, clock=lambda: clock[0])
        reservation = first.reserve(scope, "owner-a")
        self.assertTrue(reservation.acquired)
        self.assertIsNone(second.get(scope))
        first.release(scope, "owner-a", fencing_token=reservation.fencing_token)
        reservation = first.reserve(scope, "owner-a")
        self.assertTrue(reservation.acquired)
        result = AIOpsOrchestrator().run({
            "type": "OK_TO_FIRING", "id": "round3-alarm", "title": "CPU alert", "severity": "CRITICAL",
            "timestamp": "2026-07-30T11:59:00Z", "compartmentId": "compartment",
            "namespace": "oci_computeagent", "query": "CpuUtilization[1m].mean() > 85",
            "dimensions": {"resourceId": "ocid1.instance.oc1..instance"}, "provenance": {"source": "local-fixture"},
        })
        first.put(scope, "owner-a", result, fencing_token=reservation.fencing_token)
        self.assertIsNotNone(second.get(scope))
        # A stale fencing token from a prior lease must not commit or release.
        stale = first.reserve(scope, "owner-old", replace_existing=True)
        clock[0] = 1000.0
        takeover = second.reserve(scope, "owner-new", replace_existing=True)
        self.assertTrue(takeover.acquired)
        with self.assertRaises((state.ScopeMismatchError, state.ReservationRequiredError, RuntimeError)):
            first.release(scope, "owner-old", fencing_token=stale.fencing_token)
        self.assertTrue({"reserve", "get", "put", "release"}.issubset(set(backend.calls)))

    def test_approval_rejects_legacy_expected_schema(self) -> None:
        claims = _claims("strict-schema")
        grant = approval.sign_grant(claims, SECRET)
        legacy = {key: grant[key] for key in ("incidentId", "planDigest", "actionType", "parameters", "targetResourceId", "tenancyId", "compartmentId", "policyVersion", "executorIdentity", "executionGeneration", "approverIdentity", "signingKeyId")}
        with self.assertRaises((TypeError, ValueError)):
            approval.verify_and_consume_authorization(grant, SECRET, approval.ReplayStore(), now=NOW, expected=legacy, authorized_approvers={"dba@example.com"}, trusted_signing_key_ids={"local-test-key-v1"})

    def test_gate_requires_exact_binding_and_does_not_consume_on_delete(self) -> None:
        capability = _capability("gate-required")
        grant = capability
        verifier = policy.SignedGrantVerifier(secret=SECRET, expected=_expected_full(grant), authorized_approvers=frozenset({"dba@example.com"}), trusted_signing_key_ids=frozenset({"local-test-key-v1"}), trusted_now=NOW)
        gate = policy.ExecutionGate({grant["targetResourceId"]}, {grant["executorIdentity"]}, verifier=verifier, store=approval.ReplayStore())
        missing = _gate_request(capability)
        for key in ("incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest", "policyVersion", "nonce", "parametersDigest"):
            request = dict(missing); request.pop(key)
            self.assertFalse(gate.authorize(request).allowed, key)
        self.assertTrue(gate.authorize(missing).allowed)

    def test_incident_identity_cannot_be_changed_via_dataclass_replace(self) -> None:
        payload = {
            "schemaVersion": "1.1", "eventId": "event-1", "correlationId": "incident-1", "idempotencyKey": "k",
            "occurredAt": "2026-07-30T12:00:00Z", "ingestedAt": "2026-07-30T12:00:01Z",
            "tenancyId": "tenant-a", "producer": "producer-a", "source": "monitoring", "sourceQueryOrRule": "rule",
            "resource": {"id": "db-a", "type": "database", "compartmentId": "comp-a"}, "databaseIdentity": {"dbUniqueName": "db"},
            "signalType": "availability", "severity": "critical", "signature": "down", "dimensions": {}, "state": "firing",
            "payloadRef": "object://evidence/sha256:" + "a" * 64,
        }
        event = IncidentEvent.from_dict(payload, trusted_now="2026-07-30T12:00:02Z")
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(event, tenancy_id="tenant-b")

    def test_incident_identity_cannot_be_omitted_via_dataclass_replace(self) -> None:
        payload = {
            "schemaVersion": "1.1", "eventId": "event-2", "correlationId": "incident-2", "idempotencyKey": "k-2",
            "occurredAt": "2026-07-30T12:00:00Z", "ingestedAt": "2026-07-30T12:00:01Z",
            "tenancyId": "tenant-a", "producer": "producer-a", "source": "monitoring", "sourceQueryOrRule": "rule",
            "resource": {"id": "db-a", "type": "database", "compartmentId": "comp-a"}, "databaseIdentity": {"dbUniqueName": "db"},
            "signalType": "availability", "severity": "critical", "signature": "down", "dimensions": {}, "state": "firing",
            "payloadRef": "object://evidence/sha256:" + "a" * 64,
        }
        event = IncidentEvent.from_dict(payload, trusted_now="2026-07-30T12:00:02Z")
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(event, producer="")

    def test_allowlisted_actions_reject_typed_precondition_variants(self) -> None:
        invalid = {
            "restart_database_listener": [[], ["listener_down", "listener_down"], ["archiver_hung"], ["unknown_condition"]],
            "remediate_archiver_hang": [[], ["archiver_hung", "archiver_hung"], ["listener_down"], ["unknown_condition"]],
        }
        for action, values in invalid.items():
            for preconditions in values:
                with self.subTest(action=action, preconditions=preconditions):
                    with self.assertRaises((TypeError, ValueError)):
                        plan_module.GovernedRemediationPlan.from_dict(_plan(action, preconditions), trusted_now=NOW)

    def test_terraform_does_not_expose_combined_function_connector_path(self) -> None:
        terraform = (ROOT / "infra/terraform/main.tf").read_text()
        variables = (ROOT / "infra/terraform/variables.tf").read_text()
        outputs = (ROOT / "infra/terraform/outputs.tf").read_text()
        for resource_type in (
            "oci_functions_application",
            "oci_functions_function",
            "oci_sch_service_connector",
        ):
            self.assertNotRegex(terraform, rf'\bresource\s+"{resource_type}"')
        self.assertNotRegex(variables, r'\bvariable\s+"function_image"')
        self.assertNotRegex(outputs, r'\boutput\s+"(?:function|service_connector)')


if __name__ == "__main__":
    unittest.main()
