from __future__ import annotations

from dataclasses import replace
from datetime import datetime
import hashlib
from typing import Any, Mapping

from .canonical_json import canonicalize
from .governed_approval import (
    ReplayStore,
)
from .governed_execution_policy import ExecutionGate
from .governed_remediation_plan import GovernedRemediationPlan
from .collector import EvidenceCollector
from .detector import Detector
from .evaluator import Evaluator, Policy
from .executor import Executor
from .models import (
    AlarmPayload,
    GovernedExecutionContext,
    WorkflowResult,
)
from .planner import Planner
from .reporter import Reporter
from .state import ScopedWorkflowStore, ScopeMismatchError, WorkflowScope
from .verifier import Verifier


class AIOpsOrchestrator:
    """Coordinates the OCI AIOps workflow from alarm payload to RCA report."""

    def __init__(
        self,
        *,
        dry_run: bool = True,
        policy: Policy | None = None,
        store: ScopedWorkflowStore | None = None,
        scope_provider=None,
        governed_context_provider=None,
        worker_id: str = "local-worker",
    ) -> None:
        self.collector = EvidenceCollector()
        self.detector = Detector()
        self.planner = Planner()
        self.evaluator = Evaluator(policy)
        self.executor = Executor(dry_run=dry_run)
        self.verifier = Verifier()
        self.reporter = Reporter()
        self.store = store
        self.scope_provider = scope_provider
        self.governed_context_provider = governed_context_provider
        self.worker_id = worker_id
        if store is not None and not isinstance(store, ScopedWorkflowStore):
            raise TypeError("workflow state must be a scoped workflow store")
        if store is not None and scope_provider is None:
            raise ValueError("a trusted scope_provider is required for scoped workflow state")
        if governed_context_provider is not None and not callable(
            governed_context_provider
        ):
            raise TypeError("governed_context_provider must be callable")
        if governed_context_provider is not None and store is None:
            raise ValueError(
                "governed pending workflows require scoped workflow state"
            )

    def _scope_for(self, payload: dict, alarm: AlarmPayload) -> WorkflowScope:
        if self.scope_provider is not None:
            scope = self.scope_provider(payload, alarm)
            if not isinstance(scope, WorkflowScope):
                raise TypeError("scope_provider must return WorkflowScope")
            return scope
        raise ValueError("a trusted scope_provider is required for scoped workflow state")

    def run(self, payload: dict) -> WorkflowResult:
        result, _ = self.run_with_status(payload)
        return result

    def run_with_status(self, payload: dict) -> tuple[WorkflowResult, bool]:
        alarm = AlarmPayload.from_dict(payload)
        reserved = False
        scope = self._scope_for(payload, alarm) if self.store is not None else None
        fencing_token = None
        if self.store is not None:
            existing = self.store.get(scope)  # type: ignore[arg-type]
            if existing is not None:
                return existing, True
            reservation = self.store.reserve(scope, self.worker_id)  # type: ignore[arg-type]
            reserved = reservation.acquired
            fencing_token = reservation.fencing_token
            if not reserved:
                # Do not disclose whether another scope has work; callers may
                # retry the local workflow after its bounded lease expires.
                raise RuntimeError("workflow is already in progress")
        try:
            evidence = self.collector.collect(alarm)
            detection = self.detector.classify(alarm, evidence)
            plan = self.planner.create_plan(detection)
            decision = self.evaluator.evaluate(detection, plan)
            execution = self.executor.execute(plan, decision)
            verification = self.verifier.verify(plan, execution)
            report = self.reporter.create_report(
                alarm,
                detection,
                plan,
                decision,
                execution,
                verification,
            )
            result = WorkflowResult(
                alarm=alarm,
                detection=detection,
                plan=plan,
                evaluation=decision,
                execution=execution,
                verification=verification,
                report=report,
            )
            retain_lease = False
            if (
                decision.status == "PENDING_APPROVAL"
                and self.governed_context_provider is not None
            ):
                if scope is None or fencing_token is None:
                    raise ValueError(
                        "governed pending workflows require a fencing lease"
                    )
                context = self.governed_context_provider(
                    result,
                    scope,
                    fencing_token,
                )
                self._validate_pending_context(
                    result,
                    context,
                    scope,
                    expected_generation=fencing_token,
                )
                result = replace(result, governed_execution=context)
                # Persist the pending result while retaining the exact lease
                # generation authorized by its governed execution context.
                retain_lease = True
            if self.store is not None:
                self.store.put(
                    scope,  # type: ignore[arg-type]
                    self.worker_id,
                    result,
                    fencing_token=fencing_token,
                    retain_lease=retain_lease,
                )
            return result, False
        except Exception:
            if self.store is not None and reserved:
                self.store.release(scope, self.worker_id, fencing_token=fencing_token)  # type: ignore[arg-type]
            raise

    def resume_with_approval(
        self,
        pending: WorkflowResult,
        *,
        authorization: Mapping[str, Any],
        execution_gate: ExecutionGate,
        replay_store: ReplayStore,
        secret: bytes,
        now: datetime,
        authorized_approvers: set[str],
        trusted_signing_key_ids: set[str],
    ) -> WorkflowResult:
        if not isinstance(authorization, Mapping):
            raise ValueError("raw signed authorization is required")
        trusted_pending, scope, context, governed_plan = (
            self._trusted_pending_for_resume(pending, now=now)
        )
        # A malformed or unsigned request must not extend an idle checkpoint's
        # lease.  Read the prospective generation without mutation, validate a
        # grant bound to that exact fresh epoch, then atomically claim it.
        assert self.store is not None
        checkpoint, prospective_generation = self.store.pending_checkpoint(scope)
        if (
            checkpoint.to_dict(include_raw=False, redact=False)
            != trusted_pending.to_dict(include_raw=False, redact=False)
        ):
            raise ValueError("pending workflow changed before approval validation")
        prospective_context = context.rebind_execution_generation(
            prospective_generation
        )
        self._validate_pending_context(
            checkpoint,
            prospective_context,
            scope,
            governed_plan=governed_plan,
            expected_generation=prospective_generation,
        )
        expected = self._binding_from_context(governed_plan, prospective_context)
        # These values are signed grant metadata rather than workflow scope;
        # the verifier validates them against the configured trust sets.
        expected.update({
            "approverIdentity": authorization.get("approverIdentity"),
            "signingKeyId": authorization.get("signingKeyId"),
            "nonce": authorization.get("nonce"),
        })
        verifier = getattr(execution_gate, "verifier", None)
        if (
            verifier is None
            or dict(getattr(verifier, "expected", {})) != expected
            or getattr(execution_gate, "store", None) is not replay_store
            or getattr(verifier, "secret", None) != secret
            or getattr(verifier, "trusted_now", None) != now
            or getattr(verifier, "authorized_approvers", None)
            != frozenset(authorized_approvers)
            or getattr(verifier, "trusted_signing_key_ids", None)
            != frozenset(trusted_signing_key_ids)
        ):
            raise PermissionError("execution gate is not bound to the claimed authorization")
        # The verifier's non-consuming check is deliberately before the
        # conditional claim: rejected grants cannot delay an idle lease.
        verifier.prevalidate(authorization)
        claimed_pending, reservation = self.store.claim_pending(
            scope,
            self.worker_id,
            expected_generation=prospective_generation,
        )
        if reservation.fencing_token != prospective_generation:
            raise ScopeMismatchError("pending claim did not preserve its fencing epoch")
        if (
            claimed_pending.to_dict(include_raw=False, redact=False)
            != checkpoint.to_dict(include_raw=False, redact=False)
        ):
            raise ValueError("pending workflow changed during approval claim")
        context = prospective_context
        trusted_pending = replace(claimed_pending, governed_execution=context)
        self._validate_pending_context(
            trusted_pending,
            context,
            scope,
            governed_plan=governed_plan,
            expected_generation=prospective_generation,
        )
        # The gate owns nonce and action-marker consumption at the simulated
        # execution boundary.  Its verifier must be pinned to this newly
        # claimed generation, not to a caller-controlled request.
        request = {
            "executorIdentity": expected["executorIdentity"],
            "actionType": expected["actionType"],
            "resourceId": expected["targetResourceId"],
            "tenancyId": expected["tenancyId"],
            "compartmentId": expected["compartmentId"],
            "executionGeneration": expected["executionGeneration"],
            "parameters": dict(expected["parameters"]),
            "authorization": authorization,
            "incidentId": expected["incidentId"],
            "planDigest": expected["planDigest"],
            "requiredEvidenceProfile": expected["requiredEvidenceProfile"],
            "requiredEvidenceProfileDigest": expected["requiredEvidenceProfileDigest"],
            "policyVersion": expected["policyVersion"],
            "nonce": expected["nonce"],
            "parametersDigest": expected["parametersDigest"],
            "approverIdentity": expected["approverIdentity"],
            "signingKeyId": expected["signingKeyId"],
        }
        decision = execution_gate.authorize(request)
        if not decision.allowed:
            raise PermissionError(decision.reason)
        approved = trusted_pending.evaluation.__class__(
            status="APPROVED", requires_human=False, reasons=list(trusted_pending.evaluation.reasons),
            policy_version=trusted_pending.evaluation.policy_version,
            approval_id=expected["nonce"], approved_by=expected["approverIdentity"],
        )

        class _FencedGateValidator:
            def __init__(self) -> None:
                self.checked = False

            def validate_execution_authorization(
                validator_self,
                *_args: Any,
                **_kwargs: Any,
            ) -> bool:
                # This is the action-boundary check.  A stale worker whose
                # lease expired or was taken over cannot reach even the local
                # simulation executor.
                self.store.renew(
                    scope,
                    self.worker_id,
                    fencing_token=context.execution_generation,
                )
                validator_self.checked = True
                return True

        # Resume is permanently simulation-only.  Never enable the live
        # executor even if the orchestrator was constructed with dry_run=False.
        validator = _FencedGateValidator()
        execution = self.executor.__class__(dry_run=True).execute(
            trusted_pending.plan,
            approved,
            resource_id=trusted_pending.alarm.resource_id,
            authorization_validator=validator,
        )
        if not validator.checked:
            raise PermissionError(
                "execution fencing was not validated at the action boundary"
            )
        verification = self.verifier.verify(trusted_pending.plan, execution)
        report = self.reporter.create_report(
            trusted_pending.alarm,
            trusted_pending.detection,
            trusted_pending.plan,
            approved,
            execution,
            verification,
        )
        resumed = WorkflowResult(
            alarm=trusted_pending.alarm,
            detection=trusted_pending.detection,
            plan=trusted_pending.plan,
            evaluation=approved,
            execution=execution,
            verification=verification,
            report=report,
            governed_execution=context,
        )
        self.store.put(
            scope,
            self.worker_id,
            resumed,
            fencing_token=context.execution_generation,
        )
        return resumed

    def _trusted_pending_for_resume(
        self,
        pending: WorkflowResult,
        *,
        now: datetime,
    ) -> tuple[
        WorkflowResult,
        WorkflowScope,
        GovernedExecutionContext,
        GovernedRemediationPlan,
    ]:
        """Reload and validate the exact durable pending workflow."""

        if not isinstance(pending, WorkflowResult):
            raise TypeError("pending workflow result is required")
        if self.store is None:
            raise ValueError("trusted scoped workflow state is required")
        scope = self._scope_for({}, pending.alarm)
        persisted = self.store.get(scope)
        if persisted is None:
            raise ValueError("pending workflow is not present in trusted state")
        if (
            pending.to_dict(include_raw=False, redact=False)
            != persisted.to_dict(include_raw=False, redact=False)
        ):
            raise ValueError("pending workflow does not match trusted state")
        if persisted.evaluation.status != "PENDING_APPROVAL":
            raise ValueError("pending workflow is not awaiting approval")
        context = persisted.governed_execution
        if not isinstance(context, GovernedExecutionContext):
            raise ValueError(
                "pending workflow lacks a trusted governed execution context"
            )
        # Reconstruct against the current trusted clock.  This verifies every
        # strict plan field, its digest, and its active time window.
        governed_plan = GovernedRemediationPlan.from_dict(
            context.governed_plan.to_dict(),
            trusted_now=now,
        )
        self._validate_pending_context(
            persisted,
            context,
            scope,
            governed_plan=governed_plan,
            expected_generation=context.execution_generation,
        )
        return persisted, scope, context, governed_plan

    def _validate_pending_context(
        self,
        pending: WorkflowResult,
        context: Any,
        scope: WorkflowScope,
        *,
        governed_plan: GovernedRemediationPlan | None = None,
        expected_generation: int,
    ) -> None:
        if not isinstance(context, GovernedExecutionContext):
            raise TypeError(
                "governed_context_provider must return GovernedExecutionContext"
            )
        plan = governed_plan or context.governed_plan
        if not plan.validate_digest():
            raise ValueError("pending governed plan digest is invalid")
        data = plan.to_dict()
        target = data["target"]
        expected = {
            "incidentId": pending.report.incident_id,
            "planId": pending.plan.action_id,
            "actionType": pending.plan.action_type,
            "expectedOutcome": pending.plan.expected_outcome,
            "policyVersion": pending.evaluation.policy_version,
            "tenancyId": scope.tenant_id,
            "compartmentId": scope.compartment_id,
            "resourceId": scope.resource_id,
        }
        actual = {
            "incidentId": data["incidentId"],
            "planId": data["planId"],
            "actionType": data["actionType"],
            "expectedOutcome": data["expectedOutcome"],
            "policyVersion": data["policyVersion"],
            "tenancyId": target["tenancyId"],
            "compartmentId": target["compartmentId"],
            "resourceId": target["resourceId"],
        }
        if actual != expected:
            raise ValueError(
                "governed execution context does not match pending workflow"
            )
        if scope.compartment_id != pending.alarm.compartment_id:
            raise ValueError("pending workflow compartment is inconsistent")
        if scope.resource_id != pending.alarm.resource_id:
            raise ValueError("pending workflow resource is inconsistent")
        if context.execution_generation != expected_generation:
            raise ValueError(
                "governed execution generation does not match workflow fencing"
            )

    @staticmethod
    def _binding_from_context(
        plan: GovernedRemediationPlan,
        context: GovernedExecutionContext,
    ) -> dict[str, Any]:
        data = plan.to_dict()
        target = data["target"]
        return {
            "incidentId": data["incidentId"],
            "planDigest": plan.plan_digest,
            "requiredEvidenceProfile": data["requiredEvidenceProfile"],
            "requiredEvidenceProfileDigest": data[
                "requiredEvidenceProfileDigest"
            ],
            "actionType": data["actionType"],
            "parameters": data["parameters"],
            "parametersDigest": "sha256:"
            + hashlib.sha256(canonicalize(data["parameters"])).hexdigest(),
            "targetResourceId": target["resourceId"],
            "tenancyId": target["tenancyId"],
            "compartmentId": target["compartmentId"],
            "policyVersion": data["policyVersion"],
            "executorIdentity": context.executor_identity,
            "executionGeneration": context.execution_generation,
        }

    def _pending_authorization_binding(
        self,
        pending: WorkflowResult,
        *,
        now: datetime,
    ) -> dict[str, Any]:
        """Expose the exact trusted binding used to request a local grant."""

        pending, scope, context, plan = self._trusted_pending_for_resume(
            pending,
            now=now,
        )
        assert self.store is not None
        checkpoint, generation = self.store.pending_checkpoint(scope)
        if checkpoint.to_dict(include_raw=False, redact=False) != pending.to_dict(
            include_raw=False, redact=False
        ):
            raise ValueError("pending workflow changed before authorization binding")
        rebound = context.rebind_execution_generation(generation)
        self._validate_pending_context(
            checkpoint,
            rebound,
            scope,
            governed_plan=plan,
            expected_generation=generation,
        )
        return self._binding_from_context(plan, rebound)
