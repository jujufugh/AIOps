from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from .models import (
    EvidenceProfile,
    EvidenceRequirement,
    ExecutionResult,
    RemediationPlan,
    VerificationContext,
    VerificationEvidence,
    VerificationResult,
)


class TelemetryProvider(Protocol):
    def observe(
        self,
        plan: RemediationPlan,
        execution: ExecutionResult,
        *,
        verification_context: VerificationContext,
    ) -> VerificationEvidence: ...


REQUIRED_CHECKS = {
    "scale_compute_pool": {
        "resource_utilization",
        "application_latency",
        "transaction_success",
    },
    "restart_stateless_service": {
        "resource_utilization",
        "application_latency",
        "transaction_success",
    },
    "restart_database_listener": {
        "listener_status",
        "connection_probe",
        "application_errors",
    },
    "recover_database_instance": {
        "database_open",
        "connection_probe",
        "workload_health",
    },
    "remediate_archiver_hang": {
        "archive_destination",
        "redo_progress",
        "archive_backlog",
    },
    "database_hang_recovery": {
        "database_responsive",
        "blocking_cleared",
        "business_transaction",
    },
    "verify_database_recovery": {
        "cleared_event",
        "connection_probe",
        "service_health",
    },
    "security_containment_review": {
        "security_signal_contained",
        "service_health",
    },
}


# Resolution profiles are deliberately narrow, local contracts.  They do not
# initiate OCI reads; they only describe what a read-only provider must prove.
_CANONICAL_REQUIREMENTS: dict[str, tuple[EvidenceRequirement, ...]] = {
    "scale_compute_pool": (
        EvidenceRequirement(
            "resource_utilization",
            "OCI Monitoring",
            ("independent-verifier",),
            ("OCI Monitoring",),
        ),
        EvidenceRequirement(
            "application_latency",
            "OCI APM",
            ("independent-verifier",),
            ("OCI APM",),
        ),
        EvidenceRequirement(
            "transaction_success",
            "OCI APM",
            ("independent-apm",),
            ("OCI APM",),
        ),
    ),
    "restart_database_listener": (
        EvidenceRequirement(
            "listener_status",
            "Database Management",
            ("verification-reconciler",),
            ("Database Management",),
        ),
        EvidenceRequirement(
            "connection_probe",
            "database_service_probe",
            ("independent-probe",),
            ("database_service_probe",),
        ),
        EvidenceRequirement(
            "application_errors",
            "APM",
            ("apm-query-adapter",),
            ("APM",),
        ),
    ),
    "remediate_archiver_hang": (
        EvidenceRequirement(
            "archive_destination",
            "Database Management",
            ("verification-reconciler",),
            ("Database Management",),
        ),
        EvidenceRequirement(
            "redo_progress",
            "Database Management",
            ("verification-reconciler",),
            ("Database Management",),
        ),
        EvidenceRequirement(
            "archive_backlog",
            "Log Analytics",
            ("log-query-adapter",),
            ("Log Analytics",),
        ),
    ),
}

_EXECUTOR_ALIASES = frozenset({"", "executor", "action_executor", "caller"})
_CALLER_RECEIPT_KEYS = frozenset(
    {
        "post_action_state",
        "post_action_status",
        "recovery_claim",
        "caller_claim",
        "action_receipt",
        "execution_receipt",
    }
)


class Verifier:
    """Evaluates post-execution health checks."""

    def __init__(
        self,
        *,
        telemetry_provider: TelemetryProvider | None = None,
        evidence_profile: EvidenceProfile | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.telemetry_provider = telemetry_provider
        self.evidence_profile = evidence_profile
        # The verifier owns the default UTC clock; evidence timestamps never
        # establish their own freshness context.
        self.clock = clock or _utc_now

    def verify(
        self,
        plan: RemediationPlan,
        execution: ExecutionResult,
        *,
        verification_context: VerificationContext | None = None,
        trusted_execution_id: str | None = None,
    ) -> VerificationResult:
        if execution.status == "blocked":
            return VerificationResult(
                resolved=False,
                confidence=0.0,
                checks=["No verification performed because the plan was blocked."],
                follow_up=["Escalate to operator for manual triage."],
            )

        if execution.status == "awaiting_approval":
            return VerificationResult(
                resolved=False,
                confidence=0.4,
                checks=[
                    "Plan is policy-valid but waiting for human approval.",
                    "Telemetry should continue to be monitored until approval or cancellation.",
                ],
                follow_up=["Send approval request with evidence packet and plan summary."],
            )

        checks = [
            "Re-query OCI Monitoring for alarm metric status.",
            "Check OCI APM latency and error-rate traces for the impacted service.",
            "Search Log Analytics for continuing error patterns.",
            "Review Database Management / Operations Insights for resource pressure.",
        ]

        if execution.dry_run:
            return VerificationResult(
                resolved=False,
                confidence=0.35,
                checks=checks + ["Dry-run output is a plan simulation, not recovery evidence."],
                follow_up=[
                    "Execute or approve the bounded action before post-action verification.",
                    "Keep the incident open and continue telemetry monitoring.",
                ],
            )

        if plan.action_type.startswith("collect_"):
            return VerificationResult(
                resolved=False,
                confidence=0.55,
                checks=checks + ["Diagnostics were collected, but no corrective action was verified."],
                follow_up=[
                    "Review the evidence packet and select or approve the next bounded action.",
                    "Keep the incident open until service health is observed.",
                ],
            )

        if execution.status != "executed":
            return VerificationResult(
                resolved=False,
                confidence=0.2,
                checks=checks + [f"Execution state '{execution.status}' is not verifiable as completed."],
                follow_up=["Keep the incident open and reconcile the execution state."],
            )

        if self.telemetry_provider is None:
            return VerificationResult(
                resolved=False,
                confidence=0.6,
                checks=checks + ["No independent telemetry provider supplied recovery evidence."],
                follow_up=[
                    "Collect incident-specific post-action telemetry through a read-only verifier identity.",
                    "Escalate, retry, or roll back if the expected state is not reached.",
                ],
            )

        # Execution receipts are executor-controlled and cannot establish the
        # immutable verification scope.  The deprecated trusted_execution_id
        # argument is deliberately not used as authority.
        profile = self.evidence_profile
        if not _verification_context_is_valid(profile, plan, verification_context):
            return VerificationResult(
                resolved=False,
                confidence=0.6,
                checks=checks
                + [
                    "Bound evidence verification is inconclusive.",
                    "Trusted verification context is incomplete or mismatched.",
                    "Stabilization window must be at least 300 seconds.",
                ],
                follow_up=["Supply a complete verifier-owned context before verification."],
            )

        evidence = self.telemetry_provider.observe(
            plan,
            execution,
            verification_context=verification_context,
        )
        return self._verify_bound_evidence(plan, execution, evidence, checks, verification_context)

    def _verify_bound_evidence(
        self,
        plan: RemediationPlan,
        execution: ExecutionResult,
        evidence: VerificationEvidence,
        baseline_checks: list[str],
        verification_context: VerificationContext,
    ) -> VerificationResult:
        """Fail closed unless independent, post-action profile evidence is complete."""
        profile = self.evidence_profile
        assert profile is not None
        requirements = _requirements_for(profile, plan.action_type)
        required_checks = {requirement.check_name for requirement in requirements}
        observed = {check.name: check for check in evidence.checks}
        duplicate_required_checks = _has_duplicate_required_checks(evidence.checks, required_checks)
        missing_checks = sorted(required_checks - observed.keys())
        failed_checks = sorted(name for name in required_checks if name in observed and not observed[name].passed)
        missing_optional = sorted(set(profile.optional_checks) - observed.keys())

        action_completed_at = _parse_timestamp(evidence.action_completed_at)
        evidence_observed_at = _parse_timestamp(evidence.observed_at)
        invalid_required_observations = _invalid_observations(
            requirements, observed, action_completed_at, evidence_observed_at, evidence.verifier_identity
        )
        observed_times = [
            _parse_timestamp(observed[requirement.check_name].observed_at)
            for requirement in requirements
            if requirement.check_name in observed
        ]
        valid_times = [item for item in observed_times if item is not None]
        observations_span_window = (
            bool(requirements)
            and
            len(valid_times) == len(requirements)
            and (max(valid_times) - min(valid_times)).total_seconds() >= 300
        )
        bindings_valid = _bindings_match(
            profile, evidence, requirements, observed, plan, verification_context
        )
        trusted_now = _trusted_clock_now(self.clock)
        per_check_window_valid = _checks_cover_shared_window(
            requirements,
            observed,
            action_completed_at,
            evidence_observed_at,
            evidence.stabilization_window_seconds,
            trusted_now,
        )
        trusted_clock_valid = _trusted_clock_is_valid(
            trusted_now,
            evidence_observed_at,
            requirements,
            observed,
        )
        action_claim = any(key.lower() in _CALLER_RECEIPT_KEYS for key in execution.details)
        profile_matches = evidence.profile_id == profile.profile_id and _profile_is_canonical(
            profile, plan.action_type, requirements
        )
        metadata_valid = bool(
            evidence.verifier_identity
            and action_completed_at is not None
            and evidence.action_completed_at == verification_context.trusted_completion_at
            and evidence_observed_at is not None
            and evidence_observed_at > action_completed_at
            and (evidence_observed_at - action_completed_at).total_seconds() >= 300
        )
        stabilization_valid = evidence.stabilization_window_seconds >= 300
        resolved = not any(
            (
                not profile_matches,
                missing_checks,
                duplicate_required_checks,
                failed_checks,
                invalid_required_observations,
                not metadata_valid,
                not stabilization_valid,
                not observations_span_window,
                not bindings_valid,
                not per_check_window_valid,
                not trusted_clock_valid,
                action_claim,
            )
        )
        evidence_checks = [
            f"{check.name} from {check.source}: {'passed' if check.passed else 'failed'}"
            for check in evidence.checks
        ]
        optional_summary = (
            f"Missing optional checks (nonblocking): {', '.join(missing_optional) or 'none'}."
        )
        if not resolved:
            return VerificationResult(
                resolved=False,
                confidence=0.65,
                checks=baseline_checks
                + evidence_checks
                + [
                    "Bound evidence verification is inconclusive.",
                    f"Profile match: {'yes' if profile_matches else 'no'}.",
                    f"Missing required checks: {', '.join(missing_checks) or 'none'}.",
                    f"Duplicate required checks: {'yes' if duplicate_required_checks else 'no'}.",
                    f"Failed required checks: {', '.join(failed_checks) or 'none'}.",
                    f"Invalid independent post-action observations: {', '.join(invalid_required_observations) or 'none'}.",
                    f"Immutable bindings match: {'yes' if bindings_valid else 'no'}.",
                    "Stabilization window must be at least 300 seconds.",
                    "Required timestamped observations must span at least 300 seconds.",
                    "Each bound required check must cover the same 300-second stabilization window.",
                    "Required observations must be fresh against the trusted verifier clock.",
                    optional_summary,
                ],
                follow_up=[
                    "Keep the incident open until independent post-action evidence satisfies the bound profile.",
                    "Escalate, retry, or roll back if recovery evidence remains incomplete.",
                ],
            )

        return VerificationResult(
            resolved=True,
            confidence=0.9,
            checks=baseline_checks
            + [
                f"{check.name} from {check.source}: passed"
                for check in evidence.checks
                if check.name in required_checks
            ]
            + [
                f"All required profile checks passed for {evidence.stabilization_window_seconds} seconds.",
                optional_summary,
            ],
            follow_up=[
                "Attach verification evidence to incident record.",
                f"Review whether action '{plan.action_type}' should be promoted to policy-approved automation.",
            ],
        )


def _parse_timestamp(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else None
    except ValueError:
        return None


def _utc_now() -> datetime:
    """Return the verifier-owned UTC freshness reference."""
    return datetime.now(timezone.utc)


def _has_duplicate_required_checks(checks: list[object], required_checks: set[str]) -> bool:
    names = [check.name for check in checks if check.name in required_checks]  # type: ignore[union-attr]
    return len(names) != len(set(names))


def _requirements_for(profile: EvidenceProfile, action_type: str) -> tuple[EvidenceRequirement, ...]:
    """Return profile-bound requirements without treating parallel lists as proof."""
    if profile.requirements:
        return profile.requirements
    canonical = _CANONICAL_REQUIREMENTS.get(action_type, ())
    # Legacy construction remains readable, but only the exact canonical
    # contract may resolve.  This blocks a same-id profile with weakened lists.
    if (
        tuple(profile.required_checks) == tuple(item.check_name for item in canonical)
        and tuple(profile.required_sources) == tuple(dict.fromkeys(item.source for item in canonical))
    ):
        return canonical
    return ()


def _profile_is_canonical(
    profile: EvidenceProfile,
    action_type: str,
    requirements: tuple[EvidenceRequirement, ...],
) -> bool:
    canonical = _CANONICAL_REQUIREMENTS.get(action_type, ())
    if not canonical or not requirements:
        return False
    if profile.action_type and profile.action_type != action_type:
        return False
    return tuple(requirements) == canonical


def _invalid_observations(
    requirements: tuple[EvidenceRequirement, ...],
    observed: dict[str, object],
    action_completed_at: datetime | None,
    evidence_observed_at: datetime | None,
    verifier_identity: str,
) -> list[str]:
    invalid: list[str] = []
    for requirement in requirements:
        check = observed.get(requirement.check_name)
        if check is None:
            continue
        # The dictionary is constructed from TelemetryCheck instances in this module.
        check_time = _parse_timestamp(check.observed_at)  # type: ignore[union-attr]
        actor = check.actor.strip().lower()  # type: ignore[union-attr]
        capability = check.capability or check.source  # type: ignore[union-attr]
        if (
            check.source != requirement.source  # type: ignore[union-attr]
            or not check.source_identity  # type: ignore[union-attr]
            or check.source_identity not in requirement.permitted_source_identities  # type: ignore[union-attr]
            or actor in _EXECUTOR_ALIASES
            or actor == verifier_identity.strip().lower()
            or (requirement.permitted_capabilities and capability not in requirement.permitted_capabilities)
            or check_time is None
            or action_completed_at is None
            or evidence_observed_at is None
            or check_time <= action_completed_at
            or check_time > evidence_observed_at
            or (evidence_observed_at - check_time).total_seconds() > requirement.maximum_age_seconds
        ):
            invalid.append(requirement.check_name)
    return invalid


_BINDING_FIELDS = (
    "target_id",
    "action_id",
    "execution_id",
    "tenant_id",
    "compartment_id",
)


def _verification_context_is_valid(
    profile: EvidenceProfile | None,
    plan: RemediationPlan,
    verification_context: VerificationContext | None,
) -> bool:
    if profile is None or verification_context is None or not plan.action_id.strip():
        return False
    if _parse_timestamp(verification_context.trusted_completion_at) is None:
        return False
    for field in _BINDING_FIELDS:
        profile_value = getattr(profile, field)
        context_value = getattr(verification_context, field)
        if not str(profile_value).strip() or not str(context_value).strip():
            return False
        if profile_value != context_value:
            return False
    return profile.action_id == plan.action_id


def _bindings_match(
    profile: EvidenceProfile,
    evidence: VerificationEvidence,
    requirements: tuple[EvidenceRequirement, ...],
    observed: dict[str, object],
    plan: RemediationPlan,
    verification_context: VerificationContext,
) -> bool:
    """Require exact scope equality at every evidence layer when bound."""
    if not _verification_context_is_valid(profile, plan, verification_context):
        return False
    for field in _BINDING_FIELDS:
        expected = getattr(profile, field)
        if not str(expected).strip() or not str(getattr(evidence, field)).strip():
            return False
        if getattr(evidence, field) != expected:
            return False
    for requirement in requirements:
        check = observed.get(requirement.check_name)
        if check is None:
            return False
        for field in _BINDING_FIELDS:
            expected = getattr(profile, field)
            actual = getattr(check, field)
            if not str(expected).strip() or not str(actual).strip() or actual != expected:
                return False
    return True


def _checks_cover_shared_window(
    requirements: tuple[EvidenceRequirement, ...],
    observed: dict[str, object],
    action_completed_at: datetime | None,
    evidence_observed_at: datetime | None,
    window_seconds: int,
    trusted_now: datetime | None,
) -> bool:
    """Each required check must independently cover the same post-action window."""
    if (
        action_completed_at is None
        or evidence_observed_at is None
        or trusted_now is None
        or window_seconds < 300
    ):
        return False
    window_start = evidence_observed_at - timedelta(seconds=window_seconds)
    if window_start < action_completed_at:
        return False
    for requirement in requirements:
        check = observed.get(requirement.check_name)
        if check is None:
            return False
        series_values = check.observation_series  # type: ignore[union-attr]
        series = [_parse_timestamp(value) for value in series_values]
        if any(item is None for item in series):
            return False
        timestamps = [item for item in series if item is not None]
        start_value = check.interval_start_at  # type: ignore[union-attr]
        end_value = check.interval_end_at  # type: ignore[union-attr]
        if bool(start_value) != bool(end_value):
            return False
        start = _parse_timestamp(start_value) if start_value else None
        end = _parse_timestamp(end_value) if end_value else None
        if (start_value and start is None) or (end_value and end is None):
            return False
        if start is not None and end is not None:
            if start > end:
                return False
            timestamps.extend((start, end))
        if len(timestamps) < 2:
            return False
        if any(
            item <= action_completed_at
            or item > evidence_observed_at
            or item > trusted_now
            for item in timestamps
        ):
            return False
        if any(later < earlier for earlier, later in zip(series, series[1:])):
            return False
        if min(timestamps) > window_start:
            return False
        if max(timestamps) < evidence_observed_at:
            return False
    return True


def _trusted_clock_now(clock: Callable[[], datetime] | None) -> datetime | None:
    if clock is None:
        return None
    try:
        now = clock()
    except Exception:
        return None
    return now if now.tzinfo is not None and now.utcoffset() is not None else None


def _trusted_clock_is_valid(
    now: datetime | None,
    evidence_observed_at: datetime | None,
    requirements: tuple[EvidenceRequirement, ...],
    observed: dict[str, object],
) -> bool:
    if now is None:
        return False
    if evidence_observed_at is None or evidence_observed_at > now:
        return False
    for requirement in requirements:
        check = observed.get(requirement.check_name)
        if check is None:
            return False
        check_time = _parse_timestamp(check.observed_at)  # type: ignore[union-attr]
        if check_time is None or check_time > now:
            return False
        if (now - check_time).total_seconds() > requirement.maximum_age_seconds:
            return False
    return True
