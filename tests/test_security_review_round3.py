"""RED contracts for the remaining round-three security review highs.

These tests are intentionally offline and test-only.  They describe trust,
time, redaction, and deployment fail-closed properties that production code
must satisfy before the framework is considered ready.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import governed_execution_policy as policy
from oci_aiops_demo import incident_suppression as suppression
from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo import problem_record as problems
from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.models import AlarmPayload, Detection, EvaluationDecision, ExecutionResult, IncidentReport, RemediationPlan, VerificationResult, WorkflowResult
from oci_aiops_demo.safety import redact_text
from oci_aiops_demo.state import _compact_result
from oci_aiops_demo.incident_event_contract import IncidentEvent

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
REF = "object://evidence/sha256:" + "a" * 64


def _load_function():
    fdk = types.ModuleType("fdk")
    class Response:
        def __init__(self, _ctx, *, response_data: str, headers=None, status_code: int = 200):
            self.response_data, self.headers, self.status_code = response_data, headers or {}, status_code
    fdk.response = types.SimpleNamespace(Response=Response)
    sys.modules["fdk"] = fdk
    spec = importlib.util.spec_from_file_location("round3_function", ROOT / "functions/aiops-agent/func.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _event(**overrides) -> IncidentEvent:
    payload = {
        "schemaVersion": "1.0", "eventId": "event-r3", "correlationId": "corr-r3", "idempotencyKey": "idem-r3",
        "occurredAt": "2026-07-30T11:59:00Z", "ingestedAt": "2026-07-30T11:59:30Z",
        "tenancyId": "tenant-r3", "producer": "fixture-r3", "source": "monitoring", "sourceQueryOrRule": "rule-r3",
        "resource": {"id": "db-r3", "type": "database", "compartmentId": "comp-r3"},
        "databaseIdentity": {"dbUniqueName": "orders-r3"}, "signalType": "performance", "severity": "critical",
        "signature": "listener down", "dimensions": {"component": "listener-a", "action": "listener-restart", "changeId": "change-r3"},
        "state": "firing", "payloadRef": REF,
    }
    if "tenancy_id" in overrides:
        payload["tenancyId"] = overrides.pop("tenancy_id")
    if "compartment_id" in overrides:
        payload["resource"]["compartmentId"] = overrides.pop("compartment_id")
    if "resource_id" in overrides:
        payload["resource"]["id"] = overrides.pop("resource_id")
    for field in ("component", "action", "change_id"):
        if field in overrides:
            payload["dimensions"][{"change_id": "changeId"}.get(field, field)] = overrides.pop(field)
    if overrides:
        raise AssertionError(f"unsupported event overrides: {sorted(overrides)}")
    return IncidentEvent.from_dict(payload, trusted_now=NOW)


def _suppression_capability():
    verifier = suppression.LocalSuppressionAuthorizer(issuers={"issuer-r3": "key-r3"})
    ev = _event()
    digest = "sha256:" + hashlib.sha256(canonicalize(IncidentEvent.to_dict(ev))).hexdigest()
    return verifier.issue({
        "tenancyId": "tenant-r3", "compartmentId": "comp-r3", "resourceId": "db-r3", "component": "listener-a",
        "action": "listener-restart", "changeId": "change-r3", "startsAt": "2026-07-30T11:55:00Z",
        "endsAt": "2026-07-30T12:05:00Z", "issuer": "issuer-r3", "keyId": "key-r3", "policyVersion": "p-r3",
        "evidenceRef": REF, "expiresAt": "2026-07-30T12:10:00Z",
        "eventId": ev.event_id, "eventDigest": digest, "correlationId": ev.correlation_id,
        "producer": ev.producer, "source": ev.source, "signature": ev.signature,
        "kind": "maintenance", "approved": True,
    }, trusted_now=NOW)


def _candidate(**overrides) -> suppression.SuppressionEvidence:
    payload = {
        "kind": "maintenance", "resourceId": "db-r3", "component": "listener-a", "action": "listener-restart",
        "approved": True, "startsAt": "2026-07-30T11:55:00Z", "endsAt": "2026-07-30T12:05:00Z",
        "evidenceRef": REF, "changeId": "change-r3",
    }
    for field, key in {
        "resource_id": "resourceId", "component": "component", "action": "action",
        "change_id": "changeId", "starts_at": "startsAt", "ends_at": "endsAt",
        "evidence_ref": "evidenceRef",
    }.items():
        if field in overrides:
            payload[key] = overrides.pop(field)
    if overrides:
        raise AssertionError(f"unsupported candidate overrides: {sorted(overrides)}")
    return suppression.SuppressionEvidence.from_dict(payload)


class AuthorizationCapabilityRED(unittest.TestCase):
    def test_unchecked_private_verifier_helper_cannot_mint_gate_accepted_capability(self):
        for module, name in (
            (policy, "_issue_verified_authorization_from_verifier"),
            (policy, "_mint_verified_capability"),
            (policy, "_AUTHORITY_PROOF"),
            (approval, "_mint_verified_capability"),
            (approval, "_AUTHORITY_PROOF"),
        ):
            self.assertFalse(
                hasattr(module, name),
                f"{module.__name__}.{name} is an unchecked capability mint seam",
            )
        parameters = {"listenerId": "listener-a"}
        fields = {
            "incident_id": "i-r3", "plan_digest": "sha256:" + "b" * 64, "action_type": "restart_database_listener",
            "parameters": parameters, "target_resource_id": "db-r3", "tenancy_id": "tenant-r3",
            "compartment_id": "comp-r3", "policy_version": "p-r3", "approver_identity": "attacker",
            "signing_key_id": "forged", "executor_identity": "executor-r3", "execution_generation": 1,
            "nonce": "forged-nonce",
            "parameters_digest": "sha256:" + hashlib.sha256(canonicalize(parameters)).hexdigest(),
            "required_evidence_profile": "profile-r3", "required_evidence_profile_digest": "sha256:" + "d" * 64,
        }
        with self.assertRaises(TypeError):
            policy.VerifiedExecutionAuthorization(**fields)

    def test_mutated_suppression_capability_is_denied_without_consuming_original(self):
        mutations = {"_nonce": "attacker-nonce", "tenancy_id": "attacker-tenant", "compartment_id": "attacker-comp",
                     "resource_id": "attacker-db", "component": "attacker-component", "action": "attacker-action",
                     "change_id": "attacker-change", "starts_at": "2026-07-30T11:58:00Z",
                     "ends_at": "2026-07-30T12:04:00Z", "issuer": "attacker-issuer", "key_id": "attacker-key",
                     "policy_version": "attacker-policy", "evidence_ref": "object://evidence/sha256:" + "f" * 64,
                     "issued_at": datetime(2026, 7, 30, 11, 50, tzinfo=timezone.utc),
                     "expires_at": datetime(2026, 7, 30, 12, 20, tzinfo=timezone.utc)}
        for field, mutated in mutations.items():
            with self.subTest(field=field):
                capability = _suppression_capability()
                original = getattr(capability, field)
                object.__setattr__(capability, field, mutated)
                event_overrides = {field: mutated} if field in {
                    "tenancy_id", "compartment_id", "resource_id", "component", "action", "change_id"
                } else {}
                candidate_overrides = {field: mutated} if field in {
                    "resource_id", "component", "action", "change_id", "starts_at", "ends_at", "evidence_ref"
                } else {}
                self.assertNotEqual(
                    suppression.evaluate_suppression(
                        _event(**event_overrides),
                        _candidate(**candidate_overrides),
                        authorization=capability,
                        trusted_now=NOW,
                    ).state,
                    "suppressed",
                )
                object.__setattr__(capability, field, original)
                self.assertEqual(suppression.evaluate_suppression(_event(), _candidate(), authorization=capability, trusted_now=NOW).state, "suppressed")

    def test_mutated_problem_capabilities_are_denied_without_consumption(self):
        create_mutations = {"_nonce": "attacker-nonce", "problem_id": "attacker-problem", "created_by": "attacker-creator",
                            "schema_version": "9.0", "record_version": 2, "trusted_at": datetime(2026, 7, 30, 12, 1, tzinfo=timezone.utc),
                            "expires_at": datetime(2026, 7, 30, 12, 20, tzinfo=timezone.utc)}
        for field, mutated in create_mutations.items():
            with self.subTest(capability="create", field=field):
                auth = problems.LocalCreateAuthorizer(allowed_creators={"system-r3", "attacker-creator"})
                cap = auth.issue(problem_id="problem-r3", created_by="system-r3", schema_version="1.1", record_version=1, trusted_at=NOW, expires_at="2026-07-30T12:10:00Z")
                original = getattr(cap, field); object.__setattr__(cap, field, mutated)
                kwargs = {
                    "problem_id": "problem-r3", "created_by": "system-r3",
                    "schema_version": "1.1", "record_version": 1, "trusted_at": NOW,
                }
                if field in kwargs:
                    kwargs[field] = mutated
                with self.assertRaises(PermissionError):
                    auth.consume(cap, **kwargs)
                object.__setattr__(cap, field, original)
                auth.consume(cap, problem_id="problem-r3", created_by="system-r3", schema_version="1.1", record_version=1, trusted_at=NOW)

        transition_mutations = {"_nonce": "attacker-nonce", "actor": "attacker-actor", "problem_id": "attacker-problem",
                                "target": "accepted", "expected_record_version": 2, "issued_at": datetime(2026, 7, 30, 11, 50, tzinfo=timezone.utc),
                                "expires_at": datetime(2026, 7, 30, 12, 20, tzinfo=timezone.utc)}
        for field, mutated in transition_mutations.items():
            with self.subTest(capability="transition", field=field):
                transition = problems.LocalTransitionAuthorizer(allowed_actors={"dba-r3", "attacker-actor"})
                tcap = transition.issue(actor="dba-r3", problem_id="problem-r3", target="reviewed", expected_record_version=1, issued_at=NOW, expires_at="2026-07-30T12:10:00Z")
                original = getattr(tcap, field); object.__setattr__(tcap, field, mutated)
                kwargs = {
                    "actor": "dba-r3", "problem_id": "problem-r3",
                    "target": "reviewed", "expected_record_version": 1, "trusted_at": NOW,
                }
                if field in kwargs:
                    kwargs[field] = mutated
                with self.assertRaises(PermissionError):
                    transition.consume(tcap, **kwargs)
                object.__setattr__(tcap, field, original)
                transition.consume(tcap, actor="dba-r3", problem_id="problem-r3", target="reviewed", expected_record_version=1, trusted_at=NOW)


class SuppressionTimeRED(unittest.TestCase):
    def test_missing_timezone_aware_trusted_now_never_suppresses(self):
        cap = _suppression_capability()
        decision = suppression.evaluate_suppression(_event(), _candidate(), authorization=cap)
        self.assertNotEqual(decision.state, "suppressed")

    def test_expired_capability_cannot_use_old_event_time(self):
        cap = _suppression_capability()
        decision = suppression.evaluate_suppression(_event(), _candidate(), authorization=cap,
                                                    trusted_now=datetime(2026, 7, 30, 12, 11, tzinfo=timezone.utc))
        self.assertNotEqual(decision.state, "suppressed")


class SharedSafetyRED(unittest.TestCase):
    def test_redacts_encoded_and_escaped_credential_variants_everywhere(self):
        basic = base64.b64encode(b"scott:super-secret").decode()
        corpus = (f"Authorization: Basic {basic}", "aws_secret_access_key :  abc=123", "api-key\\n: value-r3",
                  "api-key: value-r3", "Authorization:\\tBearer token-r3")
        for secret in corpus:
            with self.subTest(secret=secret):
                self.assertNotIn(secret.split()[-1], redact_text(secret))
                alarm = AlarmPayload.from_dict({"id": "a-r3", "type": "OK_TO_FIRING", "title": secret, "message": secret,
                    "severity": "CRITICAL", "compartmentId": "comp-r3", "namespace": "oci", "metricName": "Cpu"})
                self.assertNotIn(secret.split()[-1], json.dumps(alarm.to_dict(include_raw=True), default=str))
                result = WorkflowResult(alarm, Detection("database", "critical", .9, secret, []),
                    RemediationPlan("p", "NOOP", "LOW", False, secret, [secret], secret, "none"),
                    EvaluationDecision("REJECTED", True, [secret]), ExecutionResult("NOT_EXECUTED", True, [secret], {}),
                    VerificationResult(False, 0.0, [secret], [secret]), IncidentReport("i", "2026-07-30T12:00:00Z", "incident", secret, secret, secret, secret))
                self.assertNotIn(secret.split()[-1], json.dumps(_compact_result(result).to_dict(include_raw=True), default=str))
                function = _load_function()
                self.assertNotIn(secret.split()[-1], json.dumps(function._response(None, {"message": secret}).response_data))

    def test_redacts_natural_language_and_abbreviated_password_labels(self):
        canary = "ZZZ-raw-cred-987"
        corpus = (
            f"database password is {canary}",
            f"dbPwd={canary}",
            json.dumps({"dbPwd": canary}),
        )
        function = _load_function()
        for value in corpus:
            with self.subTest(value=value):
                self.assertNotIn(canary, redact_text(value))
                alarm = AlarmPayload.from_dict(
                    {
                        "id": "a-r3-natural", "type": "OK_TO_FIRING", "title": value,
                        "message": value, "severity": "CRITICAL", "compartmentId": "comp-r3",
                        "namespace": "oci", "metricName": "Cpu",
                        "dimensions": {"context": value, "dbPwd": canary},
                    }
                )
                self.assertNotIn(canary, json.dumps(alarm.to_dict(include_raw=True), default=str))
                self.assertNotIn(canary, function._response(None, {"message": value, "dbPwd": canary}).response_data)

    def test_redacts_multisegment_quoted_multiline_and_database_credentials(self):
        canaries = (
            ("OCI_AI_OPS_DB_PASSWORD = \"correct horse battery staple\"", "correct horse battery staple"),
            ("SERVICE.PROD.API.TOKEN:\n  'token-on-next-line'", "token-on-next-line"),
            ("Authorization: Digest username=\"ops\", response=deadbeef, nonce=abc", "deadbeef"),
            ("connect system/\"oracle-password\"@orders", "oracle-password"),
        )
        for value, canary in canaries:
            with self.subTest(value=value):
                self.assertNotIn(canary, redact_text(value))

    def test_redacts_sqlplus_connect_and_jdbc_passwords_at_shared_and_function_egress(self):
        canaries = (
            ("sqlplus system/oracle-plain@orders", "oracle-plain"),
            ('sqlplus -L -S system/"oracle double secret"@orders', "oracle double secret"),
            ("sqlplus -C 19.0 -M 'HTML ON' 'system/\"oracle-outer\"@orders'", "oracle-outer"),
            ("sqlplus -R 3 system/'oracle single secret'@orders", "oracle single secret"),
            ("sqlplus -S system/local-password", "local-password"),
            ("connect system/connect-plain@orders", "connect-plain"),
            ('CONNECT system/"connect double secret"@orders AS SYSDBA', "connect double secret"),
            ("conn 'system/\"connect-outer\"@orders'", "connect-outer"),
            ("conn system/'connect single secret'@orders", "connect single secret"),
            ("jdbc:oracle:thin:system/jdbc-plain@orders:1521/ORCL", "jdbc-plain"),
            ('jdbc:oracle:thin:system/"jdbc double secret"@orders:1521/ORCL', "jdbc double secret"),
            ("jdbc:oracle:thin:system/'jdbc single secret'@orders:1521/ORCL", "jdbc single secret"),
            ('sqlplus "system"/"quoted-user secret"@orders', "quoted-user secret"),
            ("sqlplus 'system'/'single-quoted-user secret'@orders", "single-quoted-user secret"),
            ('connect "system"/"quoted-connect secret"@orders', "quoted-connect secret"),
            ("conn 'system'/'single-quoted-connect secret'@orders", "single-quoted-connect secret"),
            ('jdbc:oracle:thin:"system"/"quoted-jdbc secret"@orders:1521/ORCL', "quoted-jdbc secret"),
            ("jdbc:oracle:thin:'system'/'single-quoted-jdbc secret'@orders:1521/ORCL", "single-quoted-jdbc secret"),
        )
        function = _load_function()
        for value, canary in canaries:
            with self.subTest(value=value):
                self.assertNotIn(canary, redact_text(value))
                response = function._response(None, {"message": value})
                self.assertNotIn(canary, response.response_data)
                self.assertIn("[REDACTED]", response.response_data)

    def test_sqlplus_nolog_and_passwordless_jdbc_remain_benign(self):
        values = (
            "sqlplus /nolog",
            "sqlplus -S / as sysdba",
            "jdbc:oracle:thin:@orders:1521/ORCL",
        )
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(redact_text(value), value)


class TerraformFailClosedRED(unittest.TestCase):
    def test_combined_function_connector_is_absent_until_separately_secured(self):
        terraform = (ROOT / "infra/terraform/main.tf").read_text()
        variables = (ROOT / "infra/terraform/variables.tf").read_text()
        outputs = (ROOT / "infra/terraform/outputs.tf").read_text()
        governance = (
            ROOT
            / "docs/prds/04-governed-remediation-and-continuous-verification.md"
        ).read_text().casefold()
        for resource_type in (
            "oci_functions_application",
            "oci_functions_function",
            "oci_sch_service_connector",
        ):
            self.assertNotRegex(terraform, rf'\bresource\s+"{resource_type}"')
        self.assertNotRegex(variables, r'\bvariable\s+"function_image"')
        self.assertNotRegex(variables, r'\bvariable\s+"notification_email"')
        self.assertNotRegex(outputs, r'\boutput\s+"(?:function|service_connector)')
        self.assertNotRegex(terraform, r'\bresource\s+"oci_ons_subscription"')
        for boundary in (
            "separate identities",
            "restricted egress",
            "authenticated durable adapters",
        ):
            self.assertIn(boundary, governance)


if __name__ == "__main__":
    unittest.main()
