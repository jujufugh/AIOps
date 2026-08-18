"""RED contract tests for PRD01-AC-010 bound evidence verification.

These tests use only deterministic, placeholder observations.  They deliberately
exercise the additive profile/observation API that the local verifier does not
yet implement: a verifier must bind the required profile, accept only fresh
post-action observations from independent sources, and require a 300-second
continuous stabilization window.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from dataclasses import replace

from oci_aiops_demo.models import (
    EvidenceProfile,
    ExecutionResult,
    RemediationPlan,
    TelemetryCheck,
    VerificationContext,
    VerificationEvidence,
)
from oci_aiops_demo.verifier import Verifier


ACTION_COMPLETED = "2026-07-10T18:00:00Z"
WINDOW_OBSERVED = "2026-07-10T18:05:01Z"
TRUSTED_NOW = datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc)
REQUIRED_CHECKS = (
    "resource_utilization",
    "application_latency",
    "transaction_success",
)

BINDING = {
    "target_id": "ocid1.instance.oc1..target",
    "action_id": "action-placeholder-1",
    "execution_id": "execution-placeholder-1",
    "tenant_id": "ocid1.tenancy.oc1..tenant",
    "compartment_id": "ocid1.compartment.oc1..compartment",
}
_DEFAULT_CONTEXT = object()


def plan() -> RemediationPlan:
    return RemediationPlan(
        action_id="action-placeholder-1",
        action_type="scale_compute_pool",
        risk_level="medium",
        requires_approval=True,
        summary="Scale within policy.",
        steps=["Scale the stateless pool."],
        expected_outcome="Telemetry returns to target.",
        blast_radius="One stateless pool.",
    )


def execution(*, dry_run: bool = False, details: dict | None = None) -> ExecutionResult:
    return ExecutionResult(
        status="executed",
        dry_run=dry_run,
        actions=["Scale request accepted."],
        details=details or {},
    )


def profile(*, profile_id: str = "compute-scale-v1") -> EvidenceProfile:
    return EvidenceProfile(
        profile_id=profile_id,
        required_checks=REQUIRED_CHECKS,
        required_sources=("OCI Monitoring", "OCI APM"),
        optional_checks=("ops_insights_capacity",),
    )


def observation(
    name: str,
    source: str,
    *,
    observed_at: str = WINDOW_OBSERVED,
    source_identity: str = "independent-verifier",
    passed: bool = True,
    actor: str = "telemetry-provider",
) -> TelemetryCheck:
    return TelemetryCheck(
        name=name,
        source=source,
        passed=passed,
        summary="placeholder healthy observation",
        observed_at=observed_at,
        source_identity=source_identity,
        actor=actor,
    )


def healthy_evidence(
    *,
    profile_id: str = "compute-scale-v1",
    stabilization_window_seconds: int = 300,
    checks: list[TelemetryCheck] | None = None,
) -> VerificationEvidence:
    return VerificationEvidence(
        observed_at=WINDOW_OBSERVED,
        stabilization_window_seconds=stabilization_window_seconds,
        checks=checks
        or [
            observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T18:00:01Z"),
            observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z"),
            observation("transaction_success", "OCI APM", source_identity="independent-apm"),
        ],
        profile_id=profile_id,
        action_completed_at=ACTION_COMPLETED,
        verifier_identity="verification-reconciler",
    )


def bound_profile() -> EvidenceProfile:
    return EvidenceProfile(
        profile_id="compute-scale-v1",
        required_checks=REQUIRED_CHECKS,
        required_sources=("OCI Monitoring", "OCI APM"),
        optional_checks=("ops_insights_capacity",),
        **BINDING,
    )


def fully_bound_evidence() -> VerificationEvidence:
    checks = [
        TelemetryCheck(
            **{
                **observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T18:00:01Z").__dict__,
                "observation_series": ("2026-07-10T18:00:01Z", "2026-07-10T18:05:01Z"),
                "interval_start_at": "2026-07-10T18:00:01Z",
                "interval_end_at": "2026-07-10T18:05:01Z",
                **BINDING,
            }
        ),
        TelemetryCheck(
            **{
                **observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z").__dict__,
                "observation_series": ("2026-07-10T18:00:01Z", "2026-07-10T18:05:01Z"),
                "interval_start_at": "2026-07-10T18:00:01Z",
                "interval_end_at": "2026-07-10T18:05:01Z",
                **BINDING,
            }
        ),
        TelemetryCheck(
            **{
                **observation("transaction_success", "OCI APM", observed_at="2026-07-10T18:05:01Z", source_identity="independent-apm").__dict__,
                "observation_series": ("2026-07-10T18:00:01Z", "2026-07-10T18:05:01Z"),
                "interval_start_at": "2026-07-10T18:00:01Z",
                "interval_end_at": "2026-07-10T18:05:01Z",
                **BINDING,
            }
        ),
    ]
    return VerificationEvidence(
        **{
            **healthy_evidence(checks=checks).__dict__,
            **BINDING,
        }
    )


class FakeTelemetryProvider:
    """Deterministic provider; it never contacts OCI or creates live telemetry."""

    def __init__(self, evidence: VerificationEvidence) -> None:
        self.evidence = evidence
        self.observed_calls = 0

    def observe(
        self,
        _plan: RemediationPlan,
        _execution: ExecutionResult,
        *,
        verification_context: VerificationContext,
    ) -> VerificationEvidence:
        self.observed_calls += 1
        return self.evidence


class BoundEvidenceVerificationTests(unittest.TestCase):
    def verify(
        self,
        evidence: VerificationEvidence,
        *,
        bound: EvidenceProfile | None = None,
        execution_result: ExecutionResult | None = None,
        trusted_execution_id: str | None = None,
        remediation_plan: RemediationPlan | None = None,
        verification_context: VerificationContext | None | object = _DEFAULT_CONTEXT,
    ):
        context = (
            trusted_scope_context() if verification_context is _DEFAULT_CONTEXT and bound is not None
            else None if verification_context is _DEFAULT_CONTEXT
            else verification_context
        )
        return Verifier(
            telemetry_provider=FakeTelemetryProvider(evidence),
            evidence_profile=bound or profile(),
            clock=lambda: TRUSTED_NOW,
        ).verify(
            remediation_plan or plan(),
            execution_result or execution(),
            verification_context=context,
        )

    def test_fresh_complete_profile_resolves_only_after_five_minutes(self) -> None:
        result = self.verify(
            fully_bound_evidence(),
            bound=bound_profile(),
            trusted_execution_id=BINDING["execution_id"],
        )

        self.assertTrue(result.resolved, result.checks)
        self.assertIn("300", " ".join(result.checks))

    def test_sixty_to_299_seconds_is_insufficient_even_when_all_checks_pass(self) -> None:
        for seconds in (60, 299):
            with self.subTest(seconds=seconds):
                result = self.verify(healthy_evidence(stabilization_window_seconds=seconds))

                self.assertFalse(result.resolved)
                self.assertIn("300", " ".join(result.checks))

    def test_stale_or_missing_required_observation_is_inconclusive(self) -> None:
        stale = healthy_evidence(
            checks=[
                observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T17:58:00Z"),
                observation("application_latency", "OCI APM"),
                observation("transaction_success", "OCI APM", source_identity="independent-apm"),
            ]
        )
        missing = healthy_evidence(
            checks=[
                observation("resource_utilization", "OCI Monitoring"),
                observation("application_latency", "OCI APM"),
            ]
        )

        for evidence in (stale, missing):
            with self.subTest(evidence=evidence):
                result = self.verify(evidence)
                self.assertFalse(result.resolved)
                self.assertIn("inconclusive", " ".join(result.checks).lower())

    def test_profile_mismatch_and_executor_supplied_observation_never_resolve(self) -> None:
        mismatch = self.verify(healthy_evidence(profile_id="different-profile"))
        executor_supplied = self.verify(
            healthy_evidence(
                checks=[
                    observation("resource_utilization", "OCI Monitoring", actor="executor"),
                    observation("application_latency", "OCI APM", actor="executor"),
                    observation("transaction_success", "OCI APM", source_identity="independent-apm", actor="executor"),
                ]
            )
        )

        self.assertFalse(mismatch.resolved)
        self.assertFalse(executor_supplied.resolved)

    def test_profile_substitution_cannot_weaken_bound_requirements(self) -> None:
        substituted = EvidenceProfile(
            profile_id="compute-scale-v1",
            required_checks=("resource_utilization",),
            required_sources=("OCI Monitoring",),
        )

        self.assertFalse(self.verify(healthy_evidence(), bound=substituted).resolved)

    def test_missing_optional_enrichment_is_recorded_but_nonblocking(self) -> None:
        result = self.verify(
            fully_bound_evidence(),
            bound=bound_profile(),
            trusted_execution_id=BINDING["execution_id"],
        )

        self.assertTrue(result.resolved)
        checks = " ".join(result.checks).lower()
        self.assertIn("optional", checks)
        self.assertIn("ops_insights_capacity", checks)

    def test_dry_run_and_action_receipt_never_resolve(self) -> None:
        dry_run = self.verify(healthy_evidence(), execution_result=execution(dry_run=True))
        caller_claimed = self.verify(
            healthy_evidence(),
            execution_result=execution(details={"post_action_state": "healthy"}),
        )

        self.assertFalse(dry_run.resolved)
        self.assertFalse(caller_claimed.resolved)

    def test_resolution_requires_an_explicit_bound_profile(self) -> None:
        result = Verifier(telemetry_provider=FakeTelemetryProvider(healthy_evidence())).verify(
            plan(), execution()
        )

        self.assertFalse(result.resolved)

    def test_blank_or_aliased_executor_actor_never_resolves(self) -> None:
        for actor in ("", "caller", "action_executor", "executor"):
            with self.subTest(actor=actor):
                result = self.verify(
                    healthy_evidence(
                        checks=[
                            observation("resource_utilization", "OCI Monitoring", actor=actor),
                            observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z", actor=actor),
                            observation("transaction_success", "OCI APM", actor=actor, source_identity="independent-apm"),
                        ]
                    )
                )
                self.assertFalse(result.resolved)

    def test_future_or_replayed_observation_timestamps_never_resolve(self) -> None:
        for observed_at in (ACTION_COMPLETED, "2099-01-01T00:00:00Z"):
            with self.subTest(observed_at=observed_at):
                result = self.verify(
                    healthy_evidence(
                        checks=[
                            observation("resource_utilization", "OCI Monitoring", observed_at=observed_at),
                            observation("application_latency", "OCI APM", observed_at=observed_at),
                            observation("transaction_success", "OCI APM", observed_at=observed_at, source_identity="independent-apm"),
                        ]
                    )
                )
                self.assertFalse(result.resolved)

    def test_required_check_source_binding_cannot_be_satisfied_by_optional_check(self) -> None:
        evidence = healthy_evidence(
            checks=[
                observation("resource_utilization", "OCI Monitoring"),
                observation("application_latency", "OCI Monitoring", observed_at="2026-07-10T18:02:31Z"),
                observation("transaction_success", "OCI Monitoring", source_identity="independent-apm"),
                observation("ops_insights_capacity", "OCI APM"),
            ]
        )

        self.assertFalse(self.verify(evidence).resolved)

    def test_absent_or_unapproved_source_identity_never_resolves(self) -> None:
        for source_identity in ("", "untrusted-source"):
            with self.subTest(source_identity=source_identity):
                evidence = healthy_evidence(
                    checks=[
                        observation("resource_utilization", "OCI Monitoring", source_identity=source_identity),
                        observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z", source_identity=source_identity),
                        observation("transaction_success", "OCI APM", source_identity=source_identity),
                    ]
                )

                self.assertFalse(self.verify(evidence).resolved)

    def test_claimed_five_minute_duration_requires_observations_spanning_window(self) -> None:
        evidence = healthy_evidence(
            checks=[
                observation("resource_utilization", "OCI Monitoring"),
                observation("application_latency", "OCI APM"),
                observation("transaction_success", "OCI APM", source_identity="independent-apm"),
            ]
        )

        self.assertFalse(self.verify(evidence).resolved)

    def test_staggered_single_samples_do_not_prove_each_check_sustained_for_shared_window(self) -> None:
        """Each required check must cover the whole shared window, not merely span it collectively."""
        binding = dict(
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )
        bound = EvidenceProfile(
            profile_id="compute-scale-v1",
            required_checks=REQUIRED_CHECKS,
            required_sources=("OCI Monitoring", "OCI APM"),
            **binding,
        )
        checks = [
            TelemetryCheck(**{**observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T18:00:01Z").__dict__, **binding}),
            TelemetryCheck(**{**observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z").__dict__, **binding}),
            TelemetryCheck(**{**observation("transaction_success", "OCI APM", observed_at="2026-07-10T18:05:01Z", source_identity="independent-apm").__dict__, **binding}),
        ]
        evidence = VerificationEvidence(**healthy_evidence(checks=checks).__dict__, **binding)

        self.assertFalse(self.verify(evidence, bound=bound).resolved)

    def test_internally_consistent_old_evidence_is_stale_against_injected_trusted_clock(self) -> None:
        """A caller cannot make replayed evidence fresh by supplying matching timestamps."""
        evidence = healthy_evidence(
            checks=[
                observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T18:00:01Z"),
                observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z"),
                observation("transaction_success", "OCI APM", observed_at="2026-07-10T18:05:01Z", source_identity="independent-apm"),
            ]
        )
        trusted_now = datetime(2026, 7, 20, 18, 10, 1, tzinfo=timezone.utc)

        result = Verifier(
            telemetry_provider=FakeTelemetryProvider(evidence),
            evidence_profile=profile(),
            clock=lambda: trusted_now,
        ).verify(plan(), execution())

        self.assertFalse(result.resolved)

    def test_profile_evidence_and_checks_require_same_target_action_execution_tenant_and_compartment(self) -> None:
        """All evidence layers must carry and agree on the immutable incident binding."""
        bound = EvidenceProfile(
            profile_id="compute-scale-v1",
            required_checks=REQUIRED_CHECKS,
            required_sources=("OCI Monitoring", "OCI APM"),
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )
        checks = [
            TelemetryCheck(
                **{**observation("resource_utilization", "OCI Monitoring", observed_at="2026-07-10T18:00:01Z").__dict__, "interval_start_at": "2026-07-10T18:00:01Z", "interval_end_at": "2026-07-10T18:05:01Z"},
                target_id="ocid1.instance.oc1..target",
                action_id="action-placeholder-1",
                execution_id="execution-placeholder-1",
                tenant_id="ocid1.tenancy.oc1..tenant",
                compartment_id="ocid1.compartment.oc1..compartment",
            ),
            TelemetryCheck(
                **{**observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z").__dict__, "interval_start_at": "2026-07-10T18:00:01Z", "interval_end_at": "2026-07-10T18:05:01Z"},
                target_id="ocid1.instance.oc1..target",
                action_id="action-placeholder-1",
                execution_id="execution-placeholder-1",
                tenant_id="ocid1.tenancy.oc1..tenant",
                compartment_id="ocid1.compartment.oc1..compartment",
            ),
            TelemetryCheck(
                **{**observation("transaction_success", "OCI APM", source_identity="independent-apm").__dict__, "interval_start_at": "2026-07-10T18:00:01Z", "interval_end_at": "2026-07-10T18:05:01Z"},
                target_id="ocid1.instance.oc1..target",
                action_id="action-placeholder-1",
                execution_id="execution-placeholder-1",
                tenant_id="ocid1.tenancy.oc1..tenant",
                compartment_id="ocid1.compartment.oc1..compartment",
            ),
        ]
        evidence = VerificationEvidence(
            **healthy_evidence(checks=checks).__dict__,
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )

        result = Verifier(
            telemetry_provider=FakeTelemetryProvider(evidence),
            evidence_profile=bound,
            clock=lambda: datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc),
        ).verify(
            plan(),
            execution(),
            verification_context=trusted_scope_context(),
        )

        self.assertTrue(result.resolved, result.checks)

    def test_any_binding_mismatch_in_target_action_execution_tenant_or_compartment_is_inconclusive(self) -> None:
        bound = EvidenceProfile(
            profile_id="compute-scale-v1",
            required_checks=REQUIRED_CHECKS,
            required_sources=("OCI Monitoring", "OCI APM"),
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )
        evidence = VerificationEvidence(
            **healthy_evidence().__dict__,
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )
        for field in ("target_id", "action_id", "execution_id", "tenant_id", "compartment_id"):
            with self.subTest(field=field):
                mismatched = replace(evidence, **{field: f"{getattr(evidence, field)}-forged"})
                result = Verifier(
                    telemetry_provider=FakeTelemetryProvider(mismatched),
                    evidence_profile=bound,
                    clock=lambda: datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc),
                ).verify(plan(), execution())
                self.assertFalse(result.resolved)

    def test_forged_allowed_label_with_cross_target_binding_never_resolves(self) -> None:
        """Allowed source labels cannot authorize observations for another target or tenant."""
        bound = EvidenceProfile(
            profile_id="compute-scale-v1",
            required_checks=REQUIRED_CHECKS,
            required_sources=("OCI Monitoring", "OCI APM"),
            target_id="ocid1.instance.oc1..target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..tenant",
            compartment_id="ocid1.compartment.oc1..compartment",
        )
        forged_checks = [
            observation("resource_utilization", "OCI Monitoring"),
            observation("application_latency", "OCI APM", observed_at="2026-07-10T18:02:31Z"),
            observation("transaction_success", "OCI APM", source_identity="independent-apm"),
        ]
        evidence = VerificationEvidence(
            **healthy_evidence(checks=forged_checks).__dict__,
            target_id="ocid1.instance.oc1..other-target",
            action_id="action-placeholder-1",
            execution_id="execution-placeholder-1",
            tenant_id="ocid1.tenancy.oc1..other-tenant",
            compartment_id="ocid1.compartment.oc1..other-compartment",
        )

        result = Verifier(
            telemetry_provider=FakeTelemetryProvider(evidence),
            evidence_profile=bound,
            clock=lambda: datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc),
        ).verify(plan(), execution())

        self.assertFalse(result.resolved)

    def test_fully_bound_fixture_resolves_with_verifier_trusted_execution_id(self) -> None:
        result = self.verify(
            fully_bound_evidence(),
            bound=bound_profile(),
            trusted_execution_id=BINDING["execution_id"],
        )

        self.assertTrue(result.resolved, result.checks)


def trusted_scope_context(**overrides: str) -> VerificationContext:
    """Construct the verifier-owned immutable scope expected by PRD01 security controls."""
    values = {
        **BINDING,
        "trusted_completion_at": ACTION_COMPLETED,
    }
    values.update(overrides)
    return VerificationContext(**values)


class ScopeCapturingTelemetryProvider:
    """Provider double that records the scope it receives before querying telemetry."""

    def __init__(self, evidence: VerificationEvidence) -> None:
        self.evidence = evidence
        self.observed_calls = 0
        self.contexts: list[VerificationContext] = []

    def observe(
        self,
        _plan: RemediationPlan,
        _execution: ExecutionResult,
        *,
        verification_context: VerificationContext,
    ) -> VerificationEvidence:
        self.contexts.append(verification_context)
        self.observed_calls += 1
        return self.evidence


class TrustedVerificationContextTests(BoundEvidenceVerificationTests):
    def test_valid_fully_bound_context_resolves_and_provider_receives_same_immutable_scope(self) -> None:
        provider = ScopeCapturingTelemetryProvider(fully_bound_evidence())
        context = trusted_scope_context()

        result = Verifier(
            telemetry_provider=provider,
            evidence_profile=bound_profile(),
            clock=lambda: TRUSTED_NOW,
        ).verify(
            plan(),
            execution(),
            verification_context=context,
        )

        self.assertTrue(result.resolved, result.checks)
        self.assertEqual(provider.observed_calls, 1)
        self.assertEqual(provider.contexts, [context])
        self.assertEqual(
            (context.target_id, context.action_id, context.execution_id, context.tenant_id, context.compartment_id),
            (
                BINDING["target_id"],
                BINDING["action_id"],
                BINDING["execution_id"],
                BINDING["tenant_id"],
                BINDING["compartment_id"],
            ),
        )
        self.assertEqual(context.trusted_completion_at, ACTION_COMPLETED)

    def test_context_is_immutable(self) -> None:
        context = trusted_scope_context()

        with self.assertRaises((AttributeError, TypeError)):
            context.target_id = "ocid1.instance.oc1..forged"  # type: ignore[misc]

    def test_missing_or_mismatched_context_is_unresolved_without_querying_provider(self) -> None:
        cases = {
            "missing": None,
            "missing_completion": trusted_scope_context(trusted_completion_at=""),
            "wrong_target": trusted_scope_context(target_id="ocid1.instance.oc1..other-target"),
            "wrong_action": trusted_scope_context(action_id="action-forged"),
            "wrong_execution": trusted_scope_context(execution_id="execution-forged"),
            "wrong_tenant": trusted_scope_context(tenant_id="ocid1.tenancy.oc1..other-tenant"),
            "wrong_compartment": trusted_scope_context(compartment_id="ocid1.compartment.oc1..other-compartment"),
        }

        for label, context in cases.items():
            with self.subTest(context=label):
                provider = ScopeCapturingTelemetryProvider(fully_bound_evidence())
                verifier = Verifier(
                    telemetry_provider=provider,
                    evidence_profile=bound_profile(),
                    clock=lambda: TRUSTED_NOW,
                )
                if context is None:
                    result = verifier.verify(plan(), execution())
                else:
                    result = verifier.verify(plan(), execution(), verification_context=context)

                self.assertFalse(result.resolved)
                self.assertEqual(provider.observed_calls, 0)

    def test_execution_details_cannot_supply_trusted_scope(self) -> None:
        provider = ScopeCapturingTelemetryProvider(fully_bound_evidence())
        forged_details = execution(
            details={
                **BINDING,
                "trusted_completion_at": ACTION_COMPLETED,
                "verification_context": trusted_scope_context(),
            }
        )

        result = Verifier(
            telemetry_provider=provider,
            evidence_profile=bound_profile(),
            clock=lambda: TRUSTED_NOW,
        ).verify(plan(), forged_details)

        self.assertFalse(result.resolved)
        self.assertEqual(provider.observed_calls, 0)

    def test_missing_binding_field_at_any_layer_fails_closed(self) -> None:
        """Every immutable binding must be present in profile, aggregate, and checks."""
        evidence = fully_bound_evidence()
        bound = bound_profile()
        for value in ("", "   "):
            for field in BINDING:
                with self.subTest(layer="profile", field=field, value=value):
                    self.assertFalse(self.verify(
                        evidence, bound=replace(bound, **{field: value}),
                        trusted_execution_id=BINDING["execution_id"],
                    ).resolved)
                with self.subTest(layer="aggregate", field=field, value=value):
                    self.assertFalse(self.verify(
                        replace(evidence, **{field: value}), bound=bound,
                        trusted_execution_id=BINDING["execution_id"],
                    ).resolved)
                with self.subTest(layer="required_check", field=field, value=value):
                    for index, check in enumerate(evidence.checks):
                        with self.subTest(check=check.name):
                            checks = list(evidence.checks)
                            checks[index] = replace(check, **{field: value})
                            self.assertFalse(self.verify(
                                replace(evidence, checks=checks), bound=bound,
                                trusted_execution_id=BINDING["execution_id"],
                            ).resolved)
                with self.subTest(layer="all_layers", field=field, value=value):
                    checks = [replace(check, **{field: value}) for check in evidence.checks]
                    self.assertFalse(self.verify(
                        replace(evidence, **{field: value}, checks=checks),
                        bound=replace(bound, **{field: value}),
                        trusted_execution_id=BINDING["execution_id"],
                    ).resolved)

    def test_missing_or_mismatched_injected_execution_context_fails_closed(self) -> None:
        evidence = fully_bound_evidence()
        bound = bound_profile()
        for context in (None, trusted_scope_context(execution_id="execution-forged")):
            with self.subTest(context=context):
                result = self.verify(
                    evidence,
                    bound=bound,
                    execution_result=execution(details={"trusted_execution_id": BINDING["execution_id"]}),
                    verification_context=context,
                )
                self.assertFalse(result.resolved)

    def test_invalid_binding_context_does_not_query_telemetry(self) -> None:
        provider = FakeTelemetryProvider(fully_bound_evidence())
        result = Verifier(
            telemetry_provider=provider,
            evidence_profile=replace(bound_profile(), tenant_id=""),
        ).verify(
            plan(),
            execution(),
            trusted_execution_id=BINDING["execution_id"],
        )

        self.assertFalse(result.resolved)
        self.assertEqual(provider.observed_calls, 0)

    def test_plan_action_binding_is_nonempty_and_exact(self) -> None:
        bound = bound_profile()
        evidence = fully_bound_evidence()
        for action_id in ("", "   ", "forged-action"):
            with self.subTest(profile_action_id=action_id):
                self.assertFalse(self.verify(
                    evidence,
                    bound=replace(bound, action_id=action_id),
                    trusted_execution_id=BINDING["execution_id"],
                ).resolved)
        self.assertFalse(self.verify(
            evidence,
            bound=bound,
            remediation_plan=replace(plan(), action_id="forged-action"),
            trusted_execution_id=BINDING["execution_id"],
        ).resolved)

    def test_binding_mismatch_at_each_evidence_layer_fails_closed(self) -> None:
        evidence = fully_bound_evidence()
        bound = bound_profile()
        for field in BINDING:
            forged = f"{BINDING[field]}-forged"
            with self.subTest(layer="profile", field=field):
                self.assertFalse(self.verify(
                    evidence,
                    bound=replace(bound, **{field: forged}),
                    trusted_execution_id=BINDING["execution_id"],
                ).resolved)
            with self.subTest(layer="aggregate", field=field):
                self.assertFalse(self.verify(
                    replace(evidence, **{field: forged}),
                    bound=bound,
                    trusted_execution_id=BINDING["execution_id"],
                ).resolved)
            for index, check in enumerate(evidence.checks):
                with self.subTest(layer="required_check", field=field, check=check.name):
                    checks = list(evidence.checks)
                    checks[index] = replace(check, **{field: forged})
                    self.assertFalse(self.verify(
                        replace(evidence, checks=checks),
                        bound=bound,
                        trusted_execution_id=BINDING["execution_id"],
                    ).resolved)

    def test_duplicate_required_check_names_never_resolve_in_either_order(self) -> None:
        """A failed duplicate must not be hidden by dictionary reconstruction order."""
        evidence = fully_bound_evidence()
        original = next(check for check in evidence.checks if check.name == "resource_utilization")
        failed_duplicate = replace(original, passed=False, summary="duplicate invalid observation")
        for checks in (
            [failed_duplicate, *[check for check in evidence.checks if check is not original], original],
            [original, *[check for check in evidence.checks if check is not original], failed_duplicate],
        ):
            with self.subTest(last_passed=checks[-1].passed):
                result = Verifier(
                    telemetry_provider=FakeTelemetryProvider(replace(evidence, checks=checks)),
                    evidence_profile=bound_profile(),
                    clock=lambda: datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc),
                ).verify(plan(), execution(), trusted_execution_id=BINDING["execution_id"])
                self.assertFalse(result.resolved, result.checks)

    def test_invalid_interval_and_series_timestamps_never_resolve(self) -> None:
        """Every required interval/series timestamp must be valid and post-action."""
        base = fully_bound_evidence()
        variants = {
            "future": {"observation_series": ("2026-07-10T18:00:01Z", "2099-01-01T00:00:00Z"), "interval_end_at": "2099-01-01T00:00:00Z"},
            "pre_action": {"observation_series": ("2026-07-10T17:59:59Z", "2026-07-10T18:05:01Z"), "interval_start_at": "2026-07-10T17:59:59Z"},
            "reversed": {"observation_series": ("2026-07-10T18:05:01Z", "2026-07-10T18:00:01Z"), "interval_start_at": "2026-07-10T18:05:01Z", "interval_end_at": "2026-07-10T18:00:01Z"},
            "partially_invalid": {"observation_series": ("2026-07-10T18:00:01Z", "not-a-timestamp"), "interval_start_at": "not-a-timestamp"},
        }
        for label, fields in variants.items():
            checks = [replace(check, **fields) for check in base.checks]
            with self.subTest(variant=label):
                result = Verifier(
                    telemetry_provider=FakeTelemetryProvider(replace(base, checks=checks)),
                    evidence_profile=bound_profile(),
                    clock=lambda: datetime(2026, 7, 10, 18, 5, 1, tzinfo=timezone.utc),
                ).verify(plan(), execution(), trusted_execution_id=BINDING["execution_id"])
                self.assertFalse(result.resolved, result.checks)

    def test_resolution_requires_trusted_clock_and_rejects_stale_evidence_when_omitted(self) -> None:
        """Matching old evidence cannot resolve merely because no clock was supplied."""
        stale = replace(
            fully_bound_evidence(),
            observed_at="2026-07-10T18:05:01Z",
            action_completed_at="2026-07-10T18:00:00Z",
        )
        result = Verifier(
            telemetry_provider=FakeTelemetryProvider(stale),
            evidence_profile=bound_profile(),
        ).verify(plan(), execution(), trusted_execution_id=BINDING["execution_id"])
        self.assertFalse(result.resolved, result.checks)


if __name__ == "__main__":
    unittest.main()
