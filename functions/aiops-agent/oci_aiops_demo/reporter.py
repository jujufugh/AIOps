from __future__ import annotations

import hashlib

from .models import (
    AlarmPayload,
    Detection,
    EvaluationDecision,
    ExecutionResult,
    IncidentReport,
    RemediationPlan,
    VerificationResult,
    utc_now,
)


class Reporter:
    """Builds incident, problem-management, and RCA-style output."""

    def create_report(
        self,
        alarm: AlarmPayload,
        detection: Detection,
        plan: RemediationPlan,
        decision: EvaluationDecision,
        execution: ExecutionResult,
        verification: VerificationResult,
    ) -> IncidentReport:
        incident_seed = alarm.incident_correlation_key()
        incident_hash = hashlib.sha256(incident_seed.encode("utf-8")).hexdigest()[:10]
        incident_id = f"AI-Ops-{incident_hash}"
        status = "resolved" if verification.resolved else execution.status
        if decision.status == "PENDING_APPROVAL":
            approval_note = "human approval required"
        elif decision.status == "APPROVED":
            approval_note = "approved by policy or validated grant"
        else:
            approval_note = "rejected by policy"

        return IncidentReport(
            incident_id=incident_id,
            created_at=utc_now(),
            title=f"{alarm.title} ({detection.classification})",
            summary=(
                f"Alarm '{alarm.title}' was classified as {detection.classification} with "
                f"{detection.confidence:.0%} confidence. Plan status: {status}; {approval_note}."
            ),
            root_cause_hypothesis=detection.rationale,
            remediation_summary=f"{plan.summary} Execution status: {execution.status}.",
            problem_management_recommendation=(
                "Track recurrence, compare against capacity trends, and update runbooks/evaluator policy "
                "if this incident class repeats."
            ),
        )
