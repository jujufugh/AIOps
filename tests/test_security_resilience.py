from __future__ import annotations

import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from oci_aiops_demo.approval import ApprovalError, ApprovalService
from oci_aiops_demo import governed_approval
from oci_aiops_demo.governed_execution_policy import ExecutionGate, SignedGrantVerifier
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan
from oci_aiops_demo.evaluator import Evaluator
from oci_aiops_demo.executor import Executor
from oci_aiops_demo.models import (
    EvaluationDecision,
    GovernedExecutionContext,
    RemediationPlan,
)
from oci_aiops_demo.orchestrator import AIOpsOrchestrator
from oci_aiops_demo.state import (
    InMemoryWorkflowBackend,
    InMemoryWorkflowStore,
    LocalScopeProvider,
    ScopedWorkflowStore,
    WorkflowInProgress,
)


ROOT = Path(__file__).resolve().parents[1]
LOCAL_TENANT = "ocid1.tenancy.oc1..local-fixture"
LOCAL_COMPARTMENT = "ocid1.compartment.oc1..demo"
LOCAL_PRODUCER = "local.fixture.monitoring"
LOCAL_EVIDENCE_REF = "object://evidence/sha256:" + ("a" * 64)


def _governed_context_provider(trusted_now: datetime):
    def build(result, scope, fencing_token):
        action = result.plan.action_type
        if action == "restart_database_listener":
            parameters = {
                "listenerId": "listener-a",
                "serviceName": "orders-service",
                "scope": "client",
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            }
            profile = "listener-v1"
            preconditions = [
                "listener_down",
                "maintenance_suppression_cleared",
                "resource_identity_verified",
                "redundancy_verified",
                "service_registration_captured",
            ]
        elif action == "remediate_archiver_hang":
            parameters = {
                "destinationId": "destination-a",
                "maxBytes": 1024,
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            }
            profile = "archiver-v1"
            preconditions = [
                "archiver_hung",
                "fra_utilization_captured",
                "archive_destination_verified",
                "redo_rate_captured",
                "backup_retention_verified",
                "transport_role_verified",
                "alert_log_evidence_captured",
            ]
        else:
            raise ValueError("fixture has no governed plan for this action")
        governed = GovernedRemediationPlan.from_dict(
            {
                "schemaVersion": "1.0",
                "canonicalization": "RFC8785",
                "digestAlgorithm": "SHA-256",
                "incidentId": result.report.incident_id,
                "planId": result.plan.action_id,
                "requiredEvidenceProfile": profile,
                "requiredEvidenceProfileDigest": "sha256:" + ("c" * 64),
                "actionType": action,
                "parameters": parameters,
                "target": {
                    "tenancyId": scope.tenant_id,
                    "compartmentId": scope.compartment_id,
                    "resourceId": scope.resource_id,
                    "resourceType": "database",
                },
                "preconditions": preconditions,
                "expectedOutcome": result.plan.expected_outcome,
                "blastRadius": {"maxListeners": 1, "maxResources": 1},
                "retryLimit": 0,
                "compensation": "stop_and_escalate",
                "policyVersion": result.evaluation.policy_version,
                "evidenceRefs": [LOCAL_EVIDENCE_REF],
                "issuedAt": trusted_now.isoformat().replace("+00:00", "Z"),
                "expiresAt": (
                    trusted_now + timedelta(minutes=10)
                ).isoformat().replace("+00:00", "Z"),
            },
            trusted_now=trusted_now,
        )
        return GovernedExecutionContext(
            governed_plan=governed,
            executor_identity="database-executor",
            execution_generation=fencing_token,
        )

    return build


def scoped_orchestrator(
    *,
    dry_run: bool = True,
    backend: InMemoryWorkflowBackend | None = None,
    governed_now: datetime | None = None,
):
    """Build the explicit local trust/state seam used by replay tests."""
    return AIOpsOrchestrator(
        dry_run=dry_run,
        store=ScopedWorkflowStore(max_entries=10, backend=backend or InMemoryWorkflowBackend()),
        scope_provider=LocalScopeProvider(
            tenant_id=LOCAL_TENANT,
            compartment_id=LOCAL_COMPARTMENT,
            producer=LOCAL_PRODUCER,
        ),
        governed_context_provider=(
            _governed_context_provider(governed_now)
            if governed_now is not None
            else None
        ),
    )


def _gate_for_grant(pending, grant, binding, secret, now, replay_store):
    expected = {
        **binding,
        "approverIdentity": grant["approverIdentity"],
        "signingKeyId": grant["signingKeyId"],
        "nonce": grant["nonce"],
    }
    return ExecutionGate(
        {pending.alarm.resource_id}, {"database-executor"}, store=replay_store,
        verifier=SignedGrantVerifier(
            secret=secret, expected=expected,
            authorized_approvers=frozenset({"operator@example.com"}),
            trusted_signing_key_ids=frozenset({"local-test-key-v1"}),
            trusted_now=now,
        ),
    )


def mutating_plan() -> RemediationPlan:
    return RemediationPlan(
        action_id="plan-scale-compute-pool",
        action_type="scale_compute_pool",
        risk_level="medium",
        requires_approval=True,
        summary="Scale a bounded stateless pool.",
        steps=["Scale by one instance."],
        expected_outcome="Capacity recovers.",
        blast_radius="One stateless pool.",
    )


class SecurityAndResilienceTests(unittest.TestCase):
    def test_unknown_action_is_rejected_and_executor_is_default_deny(self) -> None:
        plan = replace(
            mutating_plan(),
            action_type="delete_everything",
            risk_level="low",
            requires_approval=False,
        )
        payload = json.loads(
            (ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8")
        )
        detection = AIOpsOrchestrator().run(payload).detection

        decision = Evaluator().evaluate(detection, plan)
        forged_approval = EvaluationDecision(
            status="APPROVED",
            requires_human=False,
            reasons=["forged"],
            approval_id="fake-approval",
            approved_by="attacker@example.com",
        )

        self.assertEqual(decision.status, "REJECTED")
        self.assertEqual(Executor(dry_run=False).execute(plan, forged_approval).status, "blocked")
        self.assertEqual(
            Executor(dry_run=False).execute(mutating_plan(), forged_approval).status,
            "blocked",
        )

        evaluator_only = replace(
            mutating_plan(),
            action_type="recommend_capacity_change",
            risk_level="low",
            requires_approval=False,
        )
        evaluator_decision = Evaluator().evaluate(detection, evaluator_only)
        self.assertEqual(evaluator_decision.status, "APPROVED")
        self.assertEqual(
            Executor(dry_run=False).execute(evaluator_only, evaluator_decision).status,
            "blocked",
        )

    def test_signed_approval_is_bound_single_use_and_expiring(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        service = ApprovalService(b"demo-test-secret-at-least-32-bytes", now=lambda: now)
        plan = mutating_plan()
        pending = EvaluationDecision(
            status="PENDING_APPROVAL",
            requires_human=True,
            reasons=["Human approval required."],
            policy_version="demo-policy-v2",
        )
        with self.assertRaises(ApprovalError):
            service.sign_approval(
                decision=pending,
                plan=plan,
                incident_id="AI-Ops-empty-resource",
                resource_id="",
                approver="operator@example.com",
                expires_at=now + timedelta(minutes=10),
                nonce="empty-resource-nonce",
            )
        grant = service.sign_approval(
            decision=pending,
            plan=plan,
            incident_id="AI-Ops-123",
            resource_id="ocid1.instance.oc1.iad.demo",
            approver="operator@example.com",
            expires_at=now + timedelta(minutes=10),
            nonce="approval-nonce-1",
        )

        with self.assertRaises(ApprovalError):
            service.apply_approval(
                grant=replace(grant, signature="0" * 64),
                decision=pending,
                plan=plan,
                incident_id="AI-Ops-123",
                resource_id="ocid1.instance.oc1.iad.demo",
            )

        approved = service.apply_approval(
            grant=grant,
            decision=pending,
            plan=plan,
            incident_id="AI-Ops-123",
            resource_id="ocid1.instance.oc1.iad.demo",
        )

        self.assertEqual(approved.status, "APPROVED")
        self.assertEqual(approved.approved_by, "operator@example.com")
        self.assertEqual(
            Executor(dry_run=False).execute(
                plan,
                approved,
                resource_id="ocid1.instance.oc1.iad.wrong",
                authorization_validator=service,
            ).status,
            "blocked",
        )
        self.assertEqual(
            Executor(dry_run=False).execute(
                plan,
                approved,
                resource_id="ocid1.instance.oc1.iad.demo",
                authorization_validator=service,
            ).status,
            "executed",
        )
        self.assertEqual(
            Executor(dry_run=False).execute(
                plan,
                approved,
                resource_id="ocid1.instance.oc1.iad.demo",
                authorization_validator=service,
            ).status,
            "blocked",
        )
        with self.assertRaises(ApprovalError):
            service.apply_approval(
                grant=grant,
                decision=pending,
                plan=plan,
                incident_id="AI-Ops-123",
                resource_id="ocid1.instance.oc1.iad.demo",
            )

        altered = replace(plan, blast_radius="Entire tenancy")
        altered_grant = service.sign_approval(
            decision=pending,
            plan=plan,
            incident_id="AI-Ops-456",
            resource_id="ocid1.instance.oc1.iad.demo",
            approver="operator@example.com",
            expires_at=now + timedelta(minutes=10),
            nonce="approval-nonce-2",
        )
        with self.assertRaises(ApprovalError):
            service.apply_approval(
                grant=altered_grant,
                decision=pending,
                plan=altered,
                incident_id="AI-Ops-456",
                resource_id="ocid1.instance.oc1.iad.demo",
            )

        expired_grant = service.sign_approval(
            decision=pending,
            plan=plan,
            incident_id="AI-Ops-789",
            resource_id="ocid1.instance.oc1.iad.demo",
            approver="operator@example.com",
            expires_at=now - timedelta(seconds=1),
            nonce="approval-nonce-3",
        )
        with self.assertRaises(ApprovalError):
            service.apply_approval(
                grant=expired_grant,
                decision=pending,
                plan=plan,
                incident_id="AI-Ops-789",
                resource_id="ocid1.instance.oc1.iad.demo",
            )

    def test_in_memory_demo_store_returns_prior_idempotent_result(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/database_hang.json").read_text(encoding="utf-8")
        )
        orchestrator = scoped_orchestrator()

        first, first_replayed = orchestrator.run_with_status(payload)
        second, second_replayed = orchestrator.run_with_status(payload)

        self.assertFalse(first_replayed)
        self.assertTrue(second_replayed)
        self.assertEqual(first.report.created_at, second.report.created_at)

    def test_monitoring_delivery_key_changes_with_timestamp_but_incident_key_is_stable(self) -> None:
        payload = {
            "dedupeKey": "cpu-stream-1",
            "correlationId": "cpu-stream-incident-1",
            "title": "High CPU",
            "body": "CPU threshold breached",
            "type": "OK_TO_FIRING",
            "severity": "CRITICAL",
            "timestamp": "2026-07-10T18:00:00Z",
            "compartmentId": "ocid1.compartment.oc1..demo",
            "alarmMetaData": [
                {
                    "id": "ocid1.alarm.oc1.iad.demo",
                    "severity": "CRITICAL",
                    "namespace": "oci_computeagent",
                    "query": "CpuUtilization[1m].mean() > 85",
                    "dimensions": [{"resourceId": "ocid1.instance.oc1.iad.demo"}],
                }
            ],
        }
        payload["eventId"] = "cpu-stream-delivery-1"
        recovered = dict(payload)
        recovered["eventId"] = "cpu-stream-delivery-2"
        recovered["type"] = "FIRING_TO_OK"
        recovered["timestamp"] = "2026-07-10T18:05:00Z"
        orchestrator = scoped_orchestrator()

        firing, firing_replayed = orchestrator.run_with_status(payload)
        recovery, recovery_replayed = orchestrator.run_with_status(recovered)
        duplicate, duplicate_replayed = orchestrator.run_with_status(recovered)

        self.assertFalse(firing_replayed)
        self.assertFalse(recovery_replayed)
        self.assertTrue(duplicate_replayed)
        self.assertNotEqual(firing.alarm.idempotency_key, recovery.alarm.idempotency_key)
        self.assertEqual(firing.report.incident_id, recovery.report.incident_id)
        self.assertEqual(recovery.detection.classification, "non_actionable_alarm_state")
        self.assertEqual(duplicate.alarm.alarm_type, "FIRING_TO_OK")

    def test_replay_store_is_compact_bounded_expiring_and_reserves_keys(self) -> None:
        clock = [100.0]
        store = InMemoryWorkflowStore(
            max_entries=10,
            max_bytes=6000,
            ttl_seconds=30,
            clock=lambda: clock[0],
        )
        payload = json.loads(
            (ROOT / "samples/alarms/database_latency.json").read_text(encoding="utf-8")
        )
        payload["message"] = "x" * 10000
        result = AIOpsOrchestrator().run(payload)

        existing, reserved = store.get_or_reserve(result.alarm.idempotency_key)
        self.assertIsNone(existing)
        self.assertTrue(reserved)
        with self.assertRaises(WorkflowInProgress):
            store.get_or_reserve(result.alarm.idempotency_key)
        store.put(result.alarm.idempotency_key, result)

        cached = store.get(result.alarm.idempotency_key)
        self.assertIsNotNone(cached)
        self.assertEqual(cached.alarm.raw, {})
        self.assertLessEqual(len(cached.alarm.message), 1024)
        self.assertLessEqual(store.current_bytes, 6000)

        clock[0] += 31
        self.assertIsNone(store.get(result.alarm.idempotency_key))

    def test_orchestrator_resumes_pending_plan_with_validated_grant(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        secret = b"demo-test-secret-at-least-32-bytes"
        payload = json.loads(
            (ROOT / "samples/alarms/database_listener_down.json").read_text(encoding="utf-8")
        )
        orchestrator = scoped_orchestrator(dry_run=True, governed_now=now)
        pending = orchestrator.run(payload)
        binding = orchestrator._pending_authorization_binding(
            pending,
            now=now,
        )
        grant = governed_approval.sign_grant({
            **binding,
            "approverIdentity": "operator@example.com",
            "nonce": "resume-nonce-1",
            "issuedAt": now.isoformat().replace("+00:00", "Z"),
            "expiresAt": (now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
            "executorIdentity": "database-executor",
        }, secret)
        replay_store = governed_approval.ReplayStore()
        gate = _gate_for_grant(pending, grant, binding, secret, now, replay_store)

        resumed = orchestrator.resume_with_approval(
            pending,
            authorization=grant,
            execution_gate=gate,
            replay_store=replay_store,
            secret=secret,
            now=now,
            authorized_approvers={"operator@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        replayed, was_replayed = orchestrator.run_with_status(payload)

        self.assertEqual(resumed.evaluation.status, "APPROVED")
        self.assertEqual(resumed.execution.status, "dry_run")
        self.assertFalse(resumed.verification.resolved)
        self.assertEqual(resumed.governed_execution.execution_generation, 2)
        self.assertTrue(was_replayed)
        self.assertEqual(replayed.evaluation.status, "APPROVED")

    def test_resume_rejects_gate_with_different_trust_configuration(self) -> None:
        issued_at = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        trusted_secret = b"demo-test-secret-at-least-32-bytes"
        payload = json.loads(
            (ROOT / "samples/alarms/database_listener_down.json").read_text(
                encoding="utf-8"
            )
        )
        mismatches = ("secret", "clock", "approvers", "signing_keys")
        for mismatch in mismatches:
            with self.subTest(mismatch=mismatch):
                orchestrator = scoped_orchestrator(
                    dry_run=True,
                    governed_now=issued_at,
                )
                pending = orchestrator.run(payload)
                binding = orchestrator._pending_authorization_binding(
                    pending,
                    now=issued_at,
                )
                gate_secret = (
                    b"attacker-controlled-signing-secret"
                    if mismatch == "secret"
                    else trusted_secret
                )
                grant = governed_approval.sign_grant(
                    {
                        **binding,
                        "approverIdentity": "operator@example.com",
                        "nonce": f"trust-mismatch-{mismatch}",
                        "issuedAt": issued_at.isoformat().replace("+00:00", "Z"),
                        "expiresAt": (
                            issued_at + timedelta(minutes=1)
                        ).isoformat().replace("+00:00", "Z"),
                        "executorIdentity": "database-executor",
                    },
                    gate_secret,
                )
                replay_store = governed_approval.ReplayStore()
                expected = {
                    **binding,
                    "approverIdentity": grant["approverIdentity"],
                    "signingKeyId": grant["signingKeyId"],
                    "nonce": grant["nonce"],
                }
                gate = ExecutionGate(
                    {pending.alarm.resource_id},
                    {"database-executor"},
                    store=replay_store,
                    verifier=SignedGrantVerifier(
                        secret=gate_secret,
                        expected=expected,
                        authorized_approvers=frozenset(
                            {"operator@example.com", "attacker@example.com"}
                            if mismatch == "approvers"
                            else {"operator@example.com"}
                        ),
                        trusted_signing_key_ids=frozenset(
                            {"local-test-key-v1", "attacker-key"}
                            if mismatch == "signing_keys"
                            else {"local-test-key-v1"}
                        ),
                        trusted_now=(
                            issued_at
                            if mismatch != "clock"
                            else issued_at + timedelta(seconds=30)
                        ),
                    ),
                )
                with self.assertRaises(PermissionError):
                    orchestrator.resume_with_approval(
                        pending,
                        authorization=grant,
                        execution_gate=gate,
                        replay_store=replay_store,
                        secret=trusted_secret,
                        now=issued_at,
                        authorized_approvers={"operator@example.com"},
                        trusted_signing_key_ids={"local-test-key-v1"},
                    )

    def test_signed_verifier_detaches_nested_expected_parameters(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        expected = {
            "incidentId": "incident-a",
            "planDigest": "sha256:" + ("a" * 64),
            "requiredEvidenceProfile": "listener-v1",
            "requiredEvidenceProfileDigest": "sha256:" + ("b" * 64),
            "actionType": "restart_database_listener",
            "parameters": {
                "listenerId": "listener-a",
                "serviceName": "orders-service",
                "scope": "client",
                "maxAttempts": 1,
                "timeoutSeconds": 120,
            },
            "parametersDigest": "sha256:" + ("c" * 64),
            "targetResourceId": "ocid1.database.oc1..target",
            "tenancyId": LOCAL_TENANT,
            "compartmentId": LOCAL_COMPARTMENT,
            "policyVersion": "policy-v1",
            "executorIdentity": "database-executor",
            "executionGeneration": 1,
            "approverIdentity": "operator@example.com",
            "signingKeyId": "local-test-key-v1",
            "nonce": "nested-copy",
        }
        verifier = SignedGrantVerifier(
            secret=b"demo-test-secret-at-least-32-bytes",
            expected=expected,
            authorized_approvers=frozenset({"operator@example.com"}),
            trusted_signing_key_ids=frozenset({"local-test-key-v1"}),
            trusted_now=now,
        )
        expected["parameters"]["listenerId"] = "attacker-listener"
        self.assertEqual(
            verifier.expected["parameters"]["listenerId"],
            "listener-a",
        )
        with self.assertRaises(TypeError):
            verifier.expected["parameters"]["listenerId"] = "mutated"

    def test_resume_binds_every_pending_scope_field_before_replay_consumption(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        secret = b"demo-test-secret-at-least-32-bytes"
        payload = json.loads((ROOT / "samples/alarms/database_listener_down.json").read_text(encoding="utf-8"))
        fields = ("incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest",
                  "actionType", "parameters", "targetResourceId", "tenancyId", "compartmentId",
                  "policyVersion", "executorIdentity", "executionGeneration")
        for field in fields:
            with self.subTest(field=field):
                orchestrator = scoped_orchestrator(
                    dry_run=True,
                    governed_now=now,
                )
                pending = orchestrator.run(payload)
                binding = orchestrator._pending_authorization_binding(
                    pending,
                    now=now,
                )
                base = {
                    **binding,
                    "approverIdentity": "operator@example.com",
                    "nonce": f"resume-binding-nonce-{field}",
                    "issuedAt": now.isoformat().replace("+00:00", "Z"),
                    "expiresAt": (
                        now + timedelta(minutes=10)
                    ).isoformat().replace("+00:00", "Z"),
                }
                altered = dict(base)
                altered[field] = ("tampered" if field != "executionGeneration" else 99)
                if field == "parameters":
                    altered[field] = {"listenerId": "other", "serviceName": "orders-service", "scope": "client", "maxAttempts": 1, "timeoutSeconds": 120}
                altered_grant = governed_approval.sign_grant(altered, secret)
                replay = governed_approval.ReplayStore()
                gate = _gate_for_grant(pending, altered_grant, binding, secret, now, replay)
                with self.assertRaises((TypeError, ValueError, PermissionError)):
                    orchestrator.resume_with_approval(
                        pending, authorization=altered_grant, execution_gate=gate, replay_store=replay,
                        secret=secret, now=now, authorized_approvers={"operator@example.com"},
                        trusted_signing_key_ids={"local-test-key-v1"},
                    )
                valid = governed_approval.sign_grant(base, secret)
                gate = _gate_for_grant(pending, valid, binding, secret, now, replay)
                resumed = orchestrator.resume_with_approval(
                    pending, authorization=valid, execution_gate=gate, replay_store=replay,
                    secret=secret, now=now, authorized_approvers={"operator@example.com"},
                    trusted_signing_key_ids={"local-test-key-v1"},
                )
                self.assertEqual(resumed.evaluation.status, "APPROVED")

    def test_invalid_grant_cannot_extend_pending_lease_before_takeover(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        clock = [100.0]
        backend = InMemoryWorkflowBackend()
        store = ScopedWorkflowStore(
            backend=backend, ttl_seconds=10, clock=lambda: clock[0]
        )
        orchestrator = AIOpsOrchestrator(
            store=store,
            scope_provider=LocalScopeProvider(
                tenant_id=LOCAL_TENANT,
                compartment_id=LOCAL_COMPARTMENT,
                producer=LOCAL_PRODUCER,
            ),
            governed_context_provider=_governed_context_provider(now),
            worker_id="worker-a",
        )
        payload = json.loads((ROOT / "samples/alarms/database_listener_down.json").read_text())
        pending = orchestrator.run(payload)
        scope = orchestrator._scope_for({}, pending.alarm)
        binding = orchestrator._pending_authorization_binding(pending, now=now)
        invalid = governed_approval.sign_grant({
            **binding, "approverIdentity": "operator@example.com", "nonce": "invalid-lease",
            "issuedAt": now.isoformat().replace("+00:00", "Z"),
            "expiresAt": (now + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        }, b"different-signing-secret")
        replay = governed_approval.ReplayStore()
        with self.assertRaises(ValueError):
            orchestrator.resume_with_approval(
                pending, authorization=invalid,
                execution_gate=_gate_for_grant(
                    pending, invalid, binding,
                    b"demo-test-secret-at-least-32-bytes", now, replay,
                ),
                replay_store=replay, secret=b"demo-test-secret-at-least-32-bytes",
                now=now, authorized_approvers={"operator@example.com"}, trusted_signing_key_ids={"local-test-key-v1"},
            )
        clock[0] = 111.0
        takeover = store.reserve(scope, "worker-b", replace_existing=True)
        # A retained governed checkpoint cannot be taken over through the
        # generic replacement path; resumers must use claim_pending with a
        # fresh expected generation.
        self.assertFalse(takeover.acquired)
        self.assertNotIn(store._key(scope), backend.inflight)
        self.assertEqual(store.get(scope).evaluation.status, "PENDING_APPROVAL")
        checkpoint, generation = store.pending_checkpoint(scope)
        self.assertEqual(checkpoint.evaluation.status, "PENDING_APPROVAL")
        claimed, resumed = store.claim_pending(
            scope, "worker-b", expected_generation=generation
        )
        self.assertEqual(resumed.fencing_token, 2)
        self.assertEqual(claimed.evaluation.status, "PENDING_APPROVAL")

    def test_pending_claim_is_single_winner_and_uses_fresh_generation_after_restart(self) -> None:
        now = datetime(2026, 7, 10, 18, 0, tzinfo=timezone.utc)
        backend = InMemoryWorkflowBackend()
        original = scoped_orchestrator(backend=backend, governed_now=now)
        payload = json.loads((ROOT / "samples/alarms/database_listener_down.json").read_text())
        pending = original.run(payload)
        scope = original._scope_for({}, pending.alarm)

        restarted_backend = InMemoryWorkflowBackend.from_json(backend.to_json())
        restarted = ScopedWorkflowStore(backend=restarted_backend)
        checkpoint, generation = restarted.pending_checkpoint(scope)
        self.assertEqual(checkpoint.evaluation.status, "PENDING_APPROVAL")
        self.assertEqual(generation, 2)
        claimed, reservation = restarted.claim_pending(
            scope, "worker-b", expected_generation=generation
        )
        self.assertEqual(reservation.fencing_token, generation)
        self.assertEqual(claimed.governed_execution.execution_generation, 1)
        _, later_generation = restarted.pending_checkpoint(scope)
        with self.assertRaises(WorkflowInProgress):
            # A current resumer cannot be displaced even with a later grant.
            restarted.claim_pending(scope, "worker-c", expected_generation=later_generation)

    def test_default_serialization_omits_raw_and_redacts_sensitive_dimensions(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8")
        )
        payload["dimensions"]["apiToken"] = "do-not-expose-this-value"

        serialized = AIOpsOrchestrator().run(payload).to_dict()

        self.assertNotIn("raw", serialized["alarm"])
        self.assertEqual(serialized["alarm"]["dimensions"]["apiToken"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
