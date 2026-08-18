from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import datetime, timezone

from oci_aiops_demo.models import (
    EvidenceProfile,
    ExecutionResult,
    RemediationPlan,
    TelemetryCheck,
    VerificationContext,
    VerificationEvidence,
)
from oci_aiops_demo.verifier import REQUIRED_CHECKS, Verifier


ACTION_COMPLETED = "2026-07-30T14:00:00Z"
WINDOW_STARTED = "2026-07-30T14:00:01Z"
WINDOW_MIDDLE = "2026-07-30T14:02:31Z"
WINDOW_OBSERVED = "2026-07-30T14:05:01Z"
TRUSTED_NOW = datetime(2026, 7, 30, 14, 5, 1, tzinfo=timezone.utc)

DATABASE_PROFILES = {
    "restart_database_listener": (
        ("listener_status", "Database Management", "verification-reconciler"),
        ("connection_probe", "database_service_probe", "independent-probe"),
        ("application_errors", "APM", "apm-query-adapter"),
    ),
    "remediate_archiver_hang": (
        ("archive_destination", "Database Management", "verification-reconciler"),
        ("redo_progress", "Database Management", "verification-reconciler"),
        ("archive_backlog", "Log Analytics", "log-query-adapter"),
    ),
}


class _TelemetryProvider:
    def __init__(self, evidence: VerificationEvidence) -> None:
        self.evidence = evidence

    def observe(
        self,
        _plan: RemediationPlan,
        _execution: ExecutionResult,
        *,
        verification_context: VerificationContext,
    ) -> VerificationEvidence:
        return self.evidence


def _binding(action_type: str) -> dict[str, str]:
    suffix = "listener" if action_type == "restart_database_listener" else "archiver"
    return {
        "target_id": f"ocid1.database.oc1..{suffix}",
        "action_id": f"action-{suffix}-1",
        "execution_id": f"execution-{suffix}-1",
        "tenant_id": "ocid1.tenancy.oc1..tenant",
        "compartment_id": "ocid1.compartment.oc1..compartment",
    }


def _plan(action_type: str) -> RemediationPlan:
    binding = _binding(action_type)
    return RemediationPlan(
        action_id=binding["action_id"],
        action_type=action_type,
        risk_level="medium" if action_type == "restart_database_listener" else "high",
        requires_approval=True,
        summary="Execute one governed database remediation.",
        steps=["Execute only the pre-approved bounded action."],
        expected_outcome="Independent recovery evidence remains healthy.",
        blast_radius="One registered database target.",
    )


def _profile(action_type: str) -> EvidenceProfile:
    requirements = DATABASE_PROFILES[action_type]
    binding = _binding(action_type)
    return EvidenceProfile(
        profile_id=f"{action_type}-v1",
        required_checks=tuple(item[0] for item in requirements),
        required_sources=tuple(dict.fromkeys(item[1] for item in requirements)),
        action_type=action_type,
        **binding,
    )


def _evidence(action_type: str) -> VerificationEvidence:
    requirements = DATABASE_PROFILES[action_type]
    binding = _binding(action_type)
    observed_times = (WINDOW_STARTED, WINDOW_MIDDLE, WINDOW_OBSERVED)
    checks = [
        TelemetryCheck(
            name=name,
            source=source,
            passed=True,
            summary="Independent post-action observation is healthy.",
            observed_at=observed_times[index],
            source_identity=source_identity,
            actor="telemetry-provider",
            capability=source,
            observation_series=(WINDOW_STARTED, WINDOW_OBSERVED),
            interval_start_at=WINDOW_STARTED,
            interval_end_at=WINDOW_OBSERVED,
            **binding,
        )
        for index, (name, source, source_identity) in enumerate(requirements)
    ]
    return VerificationEvidence(
        observed_at=WINDOW_OBSERVED,
        stabilization_window_seconds=300,
        checks=checks,
        profile_id=f"{action_type}-v1",
        action_completed_at=ACTION_COMPLETED,
        verifier_identity="verification-orchestrator",
        **binding,
    )


def _context(action_type: str) -> VerificationContext:
    return VerificationContext(
        **_binding(action_type),
        trusted_completion_at=ACTION_COMPLETED,
    )


def _verify(
    action_type: str,
    *,
    evidence: VerificationEvidence | None = None,
    profile: EvidenceProfile | None = None,
):
    return Verifier(
        telemetry_provider=_TelemetryProvider(evidence or _evidence(action_type)),
        evidence_profile=profile or _profile(action_type),
        clock=lambda: TRUSTED_NOW,
    ).verify(
        _plan(action_type),
        ExecutionResult(status="executed", dry_run=False, actions=["bounded action completed"]),
        verification_context=_context(action_type),
    )


class DatabaseEvidenceVerificationTests(unittest.TestCase):
    def test_canonical_database_profiles_require_the_declared_checks(self) -> None:
        for action_type, requirements in DATABASE_PROFILES.items():
            with self.subTest(action_type=action_type):
                self.assertEqual(
                    {item[0] for item in requirements},
                    REQUIRED_CHECKS[action_type],
                )

    def test_complete_independent_five_minute_evidence_resolves(self) -> None:
        for action_type in DATABASE_PROFILES:
            with self.subTest(action_type=action_type):
                result = _verify(action_type)

                self.assertTrue(result.resolved, result.checks)
                self.assertIn("300", " ".join(result.checks))

    def test_short_or_executor_supplied_database_evidence_never_resolves(self) -> None:
        for action_type in DATABASE_PROFILES:
            healthy = _evidence(action_type)
            variants = {
                "short_window": replace(healthy, stabilization_window_seconds=299),
                "executor_supplied": replace(
                    healthy,
                    checks=[
                        replace(check, actor="executor")
                        if index == 0
                        else check
                        for index, check in enumerate(healthy.checks)
                    ],
                ),
                "unapproved_identity": replace(
                    healthy,
                    checks=[
                        replace(check, source_identity="executor")
                        if index == 0
                        else check
                        for index, check in enumerate(healthy.checks)
                    ],
                ),
                "substituted_source": replace(
                    healthy,
                    checks=[
                        replace(check, source="executor_receipt")
                        if index == 0
                        else check
                        for index, check in enumerate(healthy.checks)
                    ],
                ),
            }
            for label, evidence in variants.items():
                with self.subTest(action_type=action_type, variant=label):
                    self.assertFalse(_verify(action_type, evidence=evidence).resolved)

    def test_missing_or_substituted_required_check_never_resolves(self) -> None:
        for action_type in DATABASE_PROFILES:
            healthy = _evidence(action_type)
            missing = replace(healthy, checks=healthy.checks[:-1])
            substituted = replace(
                healthy,
                checks=[
                    *healthy.checks[:-1],
                    replace(healthy.checks[-1], name="unapproved_replacement"),
                ],
            )

            for label, evidence in (("missing", missing), ("substituted", substituted)):
                with self.subTest(action_type=action_type, variant=label):
                    self.assertFalse(_verify(action_type, evidence=evidence).resolved)

    def test_profile_substitution_cannot_weaken_database_requirements(self) -> None:
        for action_type in DATABASE_PROFILES:
            canonical = _profile(action_type)
            weakened = replace(
                canonical,
                required_checks=canonical.required_checks[:1],
                required_sources=canonical.required_sources[:1],
            )
            with self.subTest(action_type=action_type):
                self.assertFalse(_verify(action_type, profile=weakened).resolved)


if __name__ == "__main__":
    unittest.main()
