from __future__ import annotations

from typing import Protocol

from .actions import EXECUTOR_ALLOWED_ACTIONS, EXECUTOR_MUTATING_ACTIONS
from .models import EvaluationDecision, ExecutionResult, RemediationPlan


class ExecutionAuthorizationValidator(Protocol):
    def validate_execution_authorization(
        self,
        decision: EvaluationDecision,
        plan: RemediationPlan,
        resource_id: str,
    ) -> bool: ...


class Executor:
    """Executes or dry-runs the approved plan.

    Mutating OCI calls are intentionally not performed unless a future live
    executor is wired in. The demo produces the exact action log that would be
    persisted as incident evidence.
    """

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    def execute(
        self,
        plan: RemediationPlan,
        decision: EvaluationDecision,
        *,
        resource_id: str = "",
        authorization_validator: ExecutionAuthorizationValidator | None = None,
    ) -> ExecutionResult:
        if plan.action_type not in EXECUTOR_ALLOWED_ACTIONS:
            return ExecutionResult(
                status="blocked",
                dry_run=self.dry_run,
                actions=["Action blocked because it is not in the executor allowlist."],
                details={"action_type": plan.action_type},
            )

        if decision.status == "REJECTED":
            return ExecutionResult(
                status="blocked",
                dry_run=self.dry_run,
                actions=["Plan blocked by evaluator."],
                details={"reasons": decision.reasons},
            )

        if decision.status == "PENDING_APPROVAL" or decision.requires_human:
            return ExecutionResult(
                status="awaiting_approval",
                dry_run=self.dry_run,
                actions=[
                    "Prepared remediation plan for Slack/email/webhook approval.",
                    "No OCI resource mutation was performed.",
                ],
                details={"action_type": plan.action_type, "risk_level": plan.risk_level},
            )

        if decision.status != "APPROVED":
            return ExecutionResult(
                status="blocked",
                dry_run=self.dry_run,
                actions=["Plan blocked because the evaluator decision state is invalid."],
                details={"decision_status": decision.status},
            )

        if plan.action_type in EXECUTOR_MUTATING_ACTIONS and (
            authorization_validator is None
            or not authorization_validator.validate_execution_authorization(
                decision,
                plan,
                resource_id,
            )
        ):
            return ExecutionResult(
                status="blocked",
                dry_run=self.dry_run,
                actions=["Mutating action requires an independently validated execution authorization."],
                details={"action_type": plan.action_type},
            )

        action_prefix = "Would execute" if self.dry_run else "Executed"
        actions = [f"{action_prefix} demo action: {step}" for step in plan.steps]
        return ExecutionResult(
            status="dry_run" if self.dry_run else "executed",
            dry_run=self.dry_run,
            actions=actions,
            details={"action_type": plan.action_type, "blast_radius": plan.blast_radius},
        )
