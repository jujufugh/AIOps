"""True-RED PRD04 local planning/evaluation composition contract.

The slice starts from an attested, ledger-committed PRD03 diagnosis and ends at
one immutable listener plan plus a ``PENDING_APPROVAL`` decision.  Approval,
execution, verification, reconciliation, Functions, Terraform, OCI, files, and
network operations are outside this module.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import ast
import hashlib
import inspect
import os
from pathlib import Path
import socket
import subprocess
import threading
import unittest
import urllib.request
from unittest.mock import patch

from tests.test_incident_diagnosis_pipeline import (
    REF,
    _bundle,
    _event,
    _evidence_contracts,
    _evidence_profile,
    _evidence_profile_payload,
    _profile,
    _runbook,
    _scope,
)
from oci_aiops_demo.approval import ApprovalService
from oci_aiops_demo.canonical_json import canonicalize
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook
from oci_aiops_demo.evidence_contracts import EvidenceBundle
from oci_aiops_demo.executor import Executor
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan
from oci_aiops_demo.incident_diagnosis_pipeline import (
    AtomicDiagnosisLedger,
    BoundDiagnosisPlan,
    DiagnosisRequest,
    DiagnosisResult,
    IncidentDiagnosisPipeline,
    SuppressionAttempt,
)
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_suppression import (
    BoundEvidenceProfile,
    LocalSuppressionAuthorizer,
    SuppressionEvidence,
)
from oci_aiops_demo.incident_timeline import IncidentTimeline
from oci_aiops_demo.problem_record import ProblemRecordRepository

# Intentionally no SkipTest fallback: until this production boundary exists,
# direct invocation and canonical unittest discovery must both be genuinely RED.
from oci_aiops_demo.governed_remediation_pipeline import (  # type: ignore[import-not-found]
    AtomicRemediationLedger,
    BoundListenerRemediationPolicy,
    GovernedRemediationPipeline,
    LocalRemediationSnapshotAuthenticator,
    RemediationDecision,
    RemediationRequest,
    RemediationResult,
    RemediationReplayConflict,
)
import oci_aiops_demo.governed_remediation_pipeline as governed_remediation_pipeline


NOW = datetime(2026, 7, 30, 12, tzinfo=timezone.utc)
TENANCY = "ocid1.tenancy.oc1..tenant"
COMPARTMENT = "ocid1.compartment.oc1..compartment"
RESOURCE = "ocid1.database.oc1..database"
LISTENER = "listener-catalog-001"


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _suppression_attempt(
    event: IncidentEvent,
    authorizer: LocalSuppressionAuthorizer,
) -> SuppressionAttempt:
    candidate = SuppressionEvidence.from_dict(
        {
            "kind": "maintenance",
            "resourceId": event.resource["id"],
            "component": "listener",
            "action": "listener-restart",
            "changeId": "chg-1",
            "approved": True,
            "startsAt": "2026-07-30T11:00:00Z",
            "endsAt": "2026-07-30T13:00:00Z",
            "evidenceRef": REF,
        }
    )
    authorization = authorizer.issue(
        {
            "tenancyId": event.tenancy_id,
            "compartmentId": event.resource["compartmentId"],
            "resourceId": event.resource["id"],
            "component": candidate.component,
            "action": candidate.action,
            "changeId": candidate.change_id,
            "startsAt": candidate.starts_at,
            "endsAt": candidate.ends_at,
            "eventId": event.event_id,
            "eventDigest": _digest(IncidentEvent.to_dict(event)),
            "correlationId": event.correlation_id,
            "producer": event.producer,
            "source": event.source,
            "signature": event.signature,
            "kind": candidate.kind,
            "approved": candidate.approved,
            "issuer": "change-system",
            "keyId": "key-1",
            "policyVersion": "1",
            "evidenceRef": candidate.evidence_ref,
            "expiresAt": "2026-07-30T14:00:00Z",
        },
        trusted_now=NOW,
    )
    return SuppressionAttempt(candidate, authorization)


def _committed_diagnosis(
    *,
    tenancy: str = TENANCY,
    compartment: str = COMPARTMENT,
    resource: str = RESOURCE,
    correlation: str = "corr-db-a",
    bundle_sequence: int = 1,
    evidence_state: str = "failed",
    dbm_freshness: str = "fresh",
    evidence_profile_version: str = "1",
    runbook_version: str = "1",
    expanded_trigger_policy: bool = False,
    suppressed: bool = False,
) -> tuple[AtomicDiagnosisLedger, DiagnosisResult]:
    raw = IncidentEvent.to_dict(_event())
    raw["tenancyId"] = tenancy
    raw["correlationId"] = correlation
    raw["resource"] = {
        "id": resource,
        "type": "database",
        "compartmentId": compartment,
    }
    event = IncidentEvent.from_dict(raw, trusted_now=NOW)
    timeline = IncidentTimeline({"monitoring": 60})
    incident_id = timeline.ingest(
        event,
        invocation_scope=_scope(event),
    ).incident_id

    profile = _profile(
        target_id=resource,
        tenancy_id=tenancy,
        compartment_id=compartment,
    )
    if evidence_profile_version == "1":
        evidence_profile = _evidence_profile(target_id=resource)
    else:
        evidence_profile = BoundEvidenceProfile.from_dict(
            {
                **_evidence_profile_payload(target_id=resource),
                "version": evidence_profile_version,
            }
        )
    base_runbook = _runbook()
    runbook = (
        base_runbook
        if runbook_version == "1"
        else DiagnosticRunbook(
            base_runbook.runbook_id,
            runbook_version,
            base_runbook.steps,
        )
    )
    plan = BoundDiagnosisPlan.bind(
        profile=profile,
        evidence_profile=evidence_profile,
        runbook=runbook,
        allowed_trigger_sources=(
            {"monitoring", "dbm"}
            if expanded_trigger_policy
            else {"monitoring"}
        ),
        allowed_signatures={"listener unavailable"},
        allowed_source_query_or_rules={"listener-v1"},
        evidence_contracts=_evidence_contracts(),
    )
    diagnosis_ledger = AtomicDiagnosisLedger()
    authorizer = LocalSuppressionAuthorizer(
        issuers={"change-system": "key-1"},
    )
    pipeline = IncidentDiagnosisPipeline(
        timeline=timeline,
        bound_plan=plan,
        atomic_ledger=diagnosis_ledger,
        suppression_authorizer=authorizer,
        clock=lambda: NOW,
    )
    if evidence_state == "failed":
        values = {"dbm": "failed", "connection-probe": "failed"}
    elif evidence_state == "conflicting":
        values = {"dbm": "healthy", "connection-probe": "failed"}
    elif evidence_state == "unscored":
        values = {}
    else:
        raise AssertionError(f"unsupported evidence_state: {evidence_state}")
    bundle: EvidenceBundle = _bundle(
        incident_id,
        profile_digest=plan.profile_digest,
        bundle_id=f"eb/{incident_id}/{bundle_sequence}",
        correlation_id=correlation,
        profile_ref=f"dbtp/us-ashburn-1/{resource}",
        provenance_target=resource,
        provenance_tenancy=tenancy,
        provenance_compartment=compartment,
        entity_ref=resource,
        dbm=dbm_freshness,
        values=values,
    )
    suppression_attempt = (
        _suppression_attempt(event, authorizer)
        if suppressed
        else None
    )
    diagnosis = pipeline.diagnose(
        DiagnosisRequest(
            incident_id,
            event.event_id,
            bundle,
            suppression_attempt,
        )
    )
    diagnosis.assert_attested()
    diagnosis_ledger.assert_committed(diagnosis)
    return diagnosis_ledger, diagnosis


def _policy(
    diagnosis: DiagnosisResult,
    *,
    tenancy: str = TENANCY,
    compartment: str = COMPARTMENT,
    resource: str = RESOURCE,
) -> BoundListenerRemediationPolicy:
    return BoundListenerRemediationPolicy.bind(
        tenancy_id=tenancy,
        compartment_id=compartment,
        resource_id=resource,
        resource_type="database",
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


def _pipeline(
    diagnosis_ledger: AtomicDiagnosisLedger,
    remediation_ledger: AtomicRemediationLedger,
    policy: BoundListenerRemediationPolicy,
) -> GovernedRemediationPipeline:
    return GovernedRemediationPipeline(
        diagnosis_ledger=diagnosis_ledger,
        remediation_ledger=remediation_ledger,
        bound_policy=policy,
        clock=lambda: NOW,
    )


class GovernedRemediationPipelineRedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.diagnosis_ledger, self.diagnosis = _committed_diagnosis()
        self.remediation_ledger = AtomicRemediationLedger()
        self.policy = _policy(self.diagnosis)
        self.pipeline = _pipeline(
            self.diagnosis_ledger,
            self.remediation_ledger,
            self.policy,
        )

    def _prepare(self) -> RemediationResult:
        return self.pipeline.prepare(RemediationRequest(self.diagnosis))

    def test_real_committed_diagnosis_produces_exact_attested_pending_plan(self) -> None:
        self.diagnosis.assert_attested()
        self.diagnosis_ledger.assert_committed(self.diagnosis)
        self.policy.assert_attested()

        result = self._prepare()
        self.assertIsInstance(result, RemediationResult)
        self.assertIsInstance(result.plan, GovernedRemediationPlan)
        self.assertIsInstance(result.decision, RemediationDecision)

        expected_plan_id = "plan:" + hashlib.sha256(
            canonicalize(
                {
                    "diagnosisResultDigest": self.diagnosis.result_digest,
                    "policyDigest": self.policy.policy_digest,
                }
            )
        ).hexdigest()
        expected_plan = {
            "schemaVersion": "1.0",
            "canonicalization": "RFC8785",
            "digestAlgorithm": "SHA-256",
            "incidentId": self.diagnosis.receipt.incident_id,
            "planId": expected_plan_id,
            "requiredEvidenceProfile": (
                self.diagnosis.receipt.required_evidence_profile_ref
            ),
            "requiredEvidenceProfileDigest": (
                self.diagnosis.receipt.required_evidence_profile_digest
            ),
            "actionType": "restart_database_listener",
            "parameters": {
                "listenerId": LISTENER,
                "serviceName": self.diagnosis.receipt.service_name,
                "scope": "client",
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            },
            "target": {
                "tenancyId": TENANCY,
                "compartmentId": COMPARTMENT,
                "resourceId": RESOURCE,
                "resourceType": "database",
            },
            "preconditions": [
                "listener_down",
                "maintenance_suppression_cleared",
                "resource_identity_verified",
                "redundancy_verified",
                "service_registration_captured",
            ],
            "expectedOutcome": (
                "Listener registration and service probe recover."
            ),
            "blastRadius": {"maxListeners": 1, "maxResources": 1},
            "retryLimit": 0,
            "compensation": "stop_and_escalate",
            "policyVersion": "policy-2026-07",
            "evidenceRefs": list(self.diagnosis.receipt.evidence_refs),
            "issuedAt": "2026-07-30T12:00:00Z",
            "expiresAt": "2026-07-30T12:02:00Z",
        }
        expected_plan["planDigest"] = _digest(expected_plan)
        self.assertEqual(result.plan.to_dict(), expected_plan)
        self.assertTrue(result.plan.validate_digest())

        expected_decision = {
            "status": "PENDING_APPROVAL",
            "planDigest": expected_plan["planDigest"],
            "diagnosisResultDigest": self.diagnosis.result_digest,
            "evidenceProfileDigest": (
                self.diagnosis.receipt.required_evidence_profile_digest
            ),
            "policyVersion": "policy-2026-07",
            "reasons": ["listener diagnosis is attested and eligible"],
            "issuedAt": "2026-07-30T12:00:00Z",
            "expiresAt": "2026-07-30T12:02:00Z",
        }
        expected_decision["decisionDigest"] = _digest(expected_decision)
        self.assertEqual(result.decision.to_dict(), expected_decision)
        self.assertEqual(result.decision.status, "PENDING_APPROVAL")
        result.assert_attested()
        self.remediation_ledger.assert_committed(result)

    def test_request_has_no_caller_scope_action_digest_or_replay_fields(self) -> None:
        with self.assertRaises(TypeError):
            RemediationRequest(
                self.diagnosis,
                resource_id=RESOURCE,
                action_type="restart_database_listener",
                plan_digest="sha256:" + ("a" * 64),
                replay_key="caller-key",
            )  # type: ignore[call-arg]
        result = self._prepare()
        self.assertEqual(
            result.decision.diagnosis_result_digest,
            self.diagnosis.result_digest,
        )
        self.assertEqual(result.decision.plan_digest, result.plan.plan_digest)

    def test_attested_diagnosis_must_be_committed_to_injected_ledger(self) -> None:
        self.diagnosis.assert_attested()
        unrelated_ledger, _ = _committed_diagnosis(bundle_sequence=2)
        for name, diagnosis_ledger in (
            ("empty", AtomicDiagnosisLedger()),
            ("unrelated", unrelated_ledger),
        ):
            remediation_ledger = AtomicRemediationLedger()
            pipeline = _pipeline(
                diagnosis_ledger,
                remediation_ledger,
                self.policy,
            )
            with self.subTest(name=name), patch.object(
                AtomicRemediationLedger,
                "commit_once",
                side_effect=AssertionError(
                    "uncommitted diagnosis reached the remediation ledger"
                ),
            ):
                with self.assertRaises(ValueError):
                    pipeline.prepare(RemediationRequest(self.diagnosis))
            self.assertEqual(remediation_ledger.plan_count, 0)

    def test_authentic_committed_ineligible_diagnoses_fail_before_plan_ledger(self) -> None:
        cases: list[tuple[str, AtomicDiagnosisLedger, DiagnosisResult]] = []
        for name, kwargs in (
            ("conflicting-low-confidence", {"evidence_state": "conflicting"}),
            ("required-gap", {"dbm_freshness": "missing"}),
            ("unscored-evidence", {"evidence_state": "unscored"}),
            ("suppressed", {"suppressed": True}),
            ("wrong-resource", {"resource": "ocid1.database.oc1..other"}),
            ("wrong-policy", {"expanded_trigger_policy": True}),
            ("wrong-profile", {"evidence_profile_version": "2"}),
            ("wrong-runbook", {"runbook_version": "2"}),
        ):
            ledger, diagnosis = _committed_diagnosis(**kwargs)
            cases.append((name, ledger, diagnosis))

        self.assertEqual(cases[0][2].receipt.status, "inconclusive")
        self.assertTrue(
            all(
                hypothesis.confidence == "low"
                for hypothesis in cases[0][2].hypotheses
            )
        )
        self.assertTrue(cases[1][2].receipt.blocking_gaps)
        self.assertEqual(cases[2][2].receipt.status, "inconclusive")
        self.assertEqual(cases[2][2].hypotheses, ())
        self.assertEqual(cases[3][2].receipt.status, "suppressed")

        for name, diagnosis_ledger, diagnosis in cases:
            remediation_ledger = AtomicRemediationLedger()
            pipeline = _pipeline(
                diagnosis_ledger,
                remediation_ledger,
                self.policy,
            )
            diagnosis.assert_attested()
            diagnosis_ledger.assert_committed(diagnosis)
            with self.subTest(name=name), patch.object(
                AtomicRemediationLedger,
                "commit_once",
                side_effect=AssertionError(
                    "ineligible diagnosis reached the remediation ledger"
                ),
            ):
                with self.assertRaises(ValueError):
                    pipeline.prepare(RemediationRequest(diagnosis))
            self.assertEqual(remediation_ledger.plan_count, 0)

    def test_attestation_commitment_and_policy_tampering_fail_closed(self) -> None:
        result = self._prepare()
        result.assert_attested()
        self.remediation_ledger.assert_committed(result)

        object.__setattr__(result.decision, "status", "APPROVED")
        with self.assertRaises(ValueError):
            result.assert_attested()
        with self.assertRaises(ValueError):
            self.remediation_ledger.assert_committed(result)
        with self.assertRaises(ValueError):
            self._prepare()
        forged_result = type(result)(result.plan, result.decision, result.replayed)
        with self.assertRaises(ValueError):
            forged_result.assert_attested()

        forged_diagnosis = replace(
            self.diagnosis,
            receipt=replace(self.diagnosis.receipt, status="suppressed"),
        )
        with self.assertRaises(ValueError):
            _pipeline(
                self.diagnosis_ledger,
                AtomicRemediationLedger(),
                self.policy,
            ).prepare(RemediationRequest(forged_diagnosis))

        policy = _policy(self.diagnosis)
        policy.assert_attested()
        object.__setattr__(policy, "timeout_seconds", 121)
        pipeline = _pipeline(
            self.diagnosis_ledger,
            AtomicRemediationLedger(),
            policy,
        )
        with patch.object(
            AtomicRemediationLedger,
            "commit_once",
            side_effect=AssertionError("mutated policy reached the ledger"),
        ):
            with self.assertRaises(ValueError):
                pipeline.prepare(RemediationRequest(self.diagnosis))

    def test_cold_eight_way_concurrency_and_snapshot_replay_are_exact(self) -> None:
        barrier = threading.Barrier(8)

        def prepare() -> RemediationResult:
            barrier.wait()
            return self._prepare()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: prepare(), range(8)))
        self.assertEqual(self.remediation_ledger.plan_count, 1)
        self.assertEqual(sum(not result.replayed for result in results), 1)
        self.assertEqual(sum(result.replayed for result in results), 7)
        self.assertEqual(
            {result.semantic_digest for result in results},
            {results[0].semantic_digest},
        )
        for result in results:
            result.assert_attested()
            self.remediation_ledger.assert_committed(result)

        snapshot_authority = LocalRemediationSnapshotAuthenticator(
            key_id="local-remediation-snapshot-v1",
            secret=b"x" * 32,
            max_ttl_seconds=120,
        )
        envelope = snapshot_authority.seal(
            self.remediation_ledger,
            issued_at=NOW,
            expires_at=NOW + timedelta(seconds=120),
        )
        rebuilt_ledger = snapshot_authority.restore(
            envelope,
            trusted_now=NOW + timedelta(seconds=1),
        )
        rebuilt = GovernedRemediationPipeline(
            diagnosis_ledger=self.diagnosis_ledger,
            remediation_ledger=rebuilt_ledger,
            bound_policy=self.policy,
            clock=lambda: NOW + timedelta(seconds=1),
        )
        replay = rebuilt.prepare(RemediationRequest(self.diagnosis))
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.semantic_digest, results[0].semantic_digest)
        replay.assert_attested()
        rebuilt_ledger.assert_committed(replay)
        self.assertEqual(rebuilt_ledger.plan_count, 1)

    def test_independent_fresh_construction_is_byte_deterministic(self) -> None:
        first = self._prepare()
        second_diagnosis_ledger, second_diagnosis = _committed_diagnosis()
        second_remediation_ledger = AtomicRemediationLedger()
        second = _pipeline(
            second_diagnosis_ledger,
            second_remediation_ledger,
            _policy(second_diagnosis),
        ).prepare(RemediationRequest(second_diagnosis))
        self.assertEqual(first.plan.to_dict(), second.plan.to_dict())
        self.assertEqual(first.decision.to_dict(), second.decision.to_dict())
        self.assertEqual(first.semantic_digest, second.semantic_digest)
        self.assertFalse(first.replayed)
        self.assertFalse(second.replayed)

    def test_same_scope_change_conflicts_while_all_scope_axes_are_isolated(self) -> None:
        first = self._prepare()
        self.assertEqual(first.decision.status, "PENDING_APPROVAL")

        changed_ledger, changed = _committed_diagnosis(bundle_sequence=2)
        self.assertNotEqual(changed.result_digest, self.diagnosis.result_digest)
        changed_pipeline = _pipeline(
            changed_ledger,
            self.remediation_ledger,
            _policy(changed),
        )
        with self.assertRaises(RemediationReplayConflict):
            changed_pipeline.prepare(RemediationRequest(changed))

        isolated: list[tuple[str, str, str, str]] = [
            (
                "ocid1.tenancy.oc1..other",
                COMPARTMENT,
                RESOURCE,
                "corr-db-a",
            ),
            (
                TENANCY,
                "ocid1.compartment.oc1..other",
                RESOURCE,
                "corr-db-a",
            ),
            (
                TENANCY,
                COMPARTMENT,
                "ocid1.database.oc1..other",
                "corr-db-a",
            ),
            (
                TENANCY,
                COMPARTMENT,
                RESOURCE,
                "corr-db-other",
            ),
        ]
        isolated_results: list[RemediationResult] = []
        for tenancy, compartment, resource, correlation in isolated:
            diagnosis_ledger, diagnosis = _committed_diagnosis(
                tenancy=tenancy,
                compartment=compartment,
                resource=resource,
                correlation=correlation,
            )
            result = _pipeline(
                diagnosis_ledger,
                self.remediation_ledger,
                _policy(
                    diagnosis,
                    tenancy=tenancy,
                    compartment=compartment,
                    resource=resource,
                ),
            ).prepare(RemediationRequest(diagnosis))
            self.assertEqual(
                result.plan.to_dict()["target"],
                {
                    "tenancyId": tenancy,
                    "compartmentId": compartment,
                    "resourceId": resource,
                    "resourceType": "database",
                },
            )
            self.assertEqual(
                result.decision.diagnosis_result_digest,
                diagnosis.result_digest,
            )
            isolated_results.append(result)
        self.assertTrue(
            all(
                result.decision.status == "PENDING_APPROVAL"
                and not result.replayed
                for result in isolated_results
            )
        )
        self.assertEqual(self.remediation_ledger.plan_count, 5)
        self.assertEqual(
            len(
                {
                    result.semantic_digest
                    for result in (first, *isolated_results)
                }
            ),
            5,
        )

    def test_policy_scope_mismatch_is_rejected_before_ledger_lookup(self) -> None:
        for name, kwargs in (
            ("tenancy", {"tenancy": "ocid1.tenancy.oc1..other"}),
            (
                "compartment",
                {"compartment": "ocid1.compartment.oc1..other"},
            ),
            ("resource", {"resource": "ocid1.database.oc1..other"}),
        ):
            diagnosis_ledger, diagnosis = _committed_diagnosis(**kwargs)
            remediation_ledger = AtomicRemediationLedger()
            pipeline = _pipeline(
                diagnosis_ledger,
                remediation_ledger,
                self.policy,
            )
            with self.subTest(name=name), patch.object(
                AtomicRemediationLedger,
                "commit_once",
                side_effect=AssertionError("scope mismatch reached ledger"),
            ):
                with self.assertRaises(ValueError):
                    pipeline.prepare(RemediationRequest(diagnosis))
            self.assertEqual(remediation_ledger.plan_count, 0)

    def test_deterministic_failed_producer_wakes_all_waiters_and_retries(self) -> None:
        barrier = threading.Barrier(8)
        producer_started = threading.Event()
        release_failure = threading.Event()

        def fail(*args: object, **kwargs: object) -> object:
            producer_started.set()
            if not release_failure.wait(timeout=2):
                raise AssertionError("test did not release failed producer")
            raise RuntimeError("deterministic producer failure")

        def prepare() -> RemediationResult:
            barrier.wait()
            return self._prepare()

        with patch.object(
            GovernedRemediationPlan,
            "from_dict",
            side_effect=fail,
        ) as constructor:
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(prepare) for _ in range(8)]
                self.assertTrue(producer_started.wait(timeout=2))
                self.assertTrue(
                    self.remediation_ledger.wait_for_waiters(
                        7,
                        timeout_seconds=2,
                    )
                )
                release_failure.set()
                for future in futures:
                    with self.assertRaisesRegex(
                        RuntimeError,
                        "deterministic producer failure",
                    ):
                        future.result(timeout=2)
            self.assertEqual(constructor.call_count, 1)
        self.assertEqual(self.remediation_ledger.plan_count, 0)
        retry = self._prepare()
        self.assertFalse(retry.replayed)
        self.assertEqual(retry.decision.status, "PENDING_APPROVAL")
        self.assertEqual(self.remediation_ledger.plan_count, 1)

    def test_module_is_strictly_planning_only_and_runtime_has_no_side_effects(self) -> None:
        allowed_public = (
            "AtomicRemediationLedger",
            "BoundListenerRemediationPolicy",
            "GovernedRemediationPipeline",
            "LocalRemediationSnapshotAuthenticator",
            "RemediationDecision",
            "RemediationReplayConflict",
            "RemediationRequest",
            "RemediationResult",
        )
        self.assertEqual(
            tuple(governed_remediation_pipeline.__all__),
            allowed_public,
        )
        public_callables = {
            name
            for name, value in vars(governed_remediation_pipeline).items()
            if (
                not name.startswith("_")
                and callable(value)
                and getattr(value, "__module__", None)
                == governed_remediation_pipeline.__name__
            )
        }
        self.assertEqual(public_callables, set(allowed_public))

        source = inspect.getsource(governed_remediation_pipeline)
        tree = ast.parse(source)
        imports: set[str] = set()
        local_imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    local_imports.add((node.module or "").split(".", 1)[0])
                else:
                    imports.add((node.module or "").split(".", 1)[0])
        self.assertLessEqual(
            imports,
            {
                "__future__",
                "collections",
                "dataclasses",
                "datetime",
                "hashlib",
                "hmac",
                "re",
                "threading",
                "typing",
            },
        )
        self.assertLessEqual(
            local_imports,
            {
                "canonical_json",
                "governed_remediation_plan",
                "incident_diagnosis_pipeline",
            },
        )
        forbidden_calls = {
            "approve",
            "apply_approval",
            "authorize",
            "check_call",
            "create",
            "create_connection",
            "execute",
            "grant",
            "mkdir",
            "open",
            "Popen",
            "reconcile",
            "rename",
            "replace",
            "run",
            "sign",
            "socket",
            "system",
            "touch",
            "unlink",
            "urlopen",
            "verify",
            "write_bytes",
            "write_text",
        }
        call_names: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                call_names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                call_names.add(node.func.attr)
        self.assertFalse(call_names & forbidden_calls)

        with (
            patch("builtins.open", side_effect=AssertionError("file open")),
            patch.object(Path, "open", side_effect=AssertionError("path open")),
            patch.object(Path, "write_text", side_effect=AssertionError("file write")),
            patch.object(Path, "write_bytes", side_effect=AssertionError("file write")),
            patch.object(Path, "touch", side_effect=AssertionError("file write")),
            patch.object(Path, "mkdir", side_effect=AssertionError("file write")),
            patch.object(os, "system", side_effect=AssertionError("process")),
            patch.object(subprocess, "run", side_effect=AssertionError("process")),
            patch.object(subprocess, "Popen", side_effect=AssertionError("process")),
            patch.object(socket, "socket", side_effect=AssertionError("network")),
            patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("network"),
            ),
            patch.object(
                urllib.request,
                "urlopen",
                side_effect=AssertionError("network"),
            ),
            patch.object(
                ApprovalService,
                "apply_approval",
                side_effect=AssertionError("approval"),
            ),
            patch.object(
                Executor,
                "execute",
                side_effect=AssertionError("execution"),
            ),
            patch.object(
                ProblemRecordRepository,
                "create",
                side_effect=AssertionError("problem mutation"),
            ),
        ):
            result = self._prepare()
        self.assertEqual(result.decision.status, "PENDING_APPROVAL")
        self.assertFalse(result.replayed)


if __name__ == "__main__":
    unittest.main()
