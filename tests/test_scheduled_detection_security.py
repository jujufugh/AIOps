"""Adversarial PRD02 contracts for authenticated scheduled evaluation."""

from __future__ import annotations

from types import MappingProxyType
import unittest

from oci_aiops_demo.scheduled_detection_rules import (
    AuthenticatedScheduledEvaluationContext,
    LocalScheduledEvaluationAuthorizer,
    ScheduledDetectionRule,
    evaluate_scheduled,
    evaluation_window,
    scheduled_health_reference,
    scheduled_observations_reference,
    scheduled_rule_digest,
)


TENANCY = "ocid1.tenancy.oc1..scheduled"
COMPARTMENT = "ocid1.compartment.oc1..scheduled"
RESOURCE = "ocid1.database.oc1.iad.scheduled"
ENTITY = "log-analytics-entity-scheduled"
SOURCE = "TNSAlertLogSource"
PRODUCER = "local.scheduled-query"
HEALTH_REF = "object://evidence/sha256:" + "a" * 64
EVALUATED_AT = "2026-07-21T12:05:00Z"
TRUSTED_NOW = "2026-07-21T12:06:00Z"


def rule(*, kind: str = "rate", threshold: int = 1) -> ScheduledDetectionRule:
    return ScheduledDetectionRule.from_dict({
        "id": "listener-scheduled",
        "version": "2.1",
        "kind": kind,
        "frequencySeconds": 300,
        "lateArrivalAllowanceSeconds": 120,
        "overlapSeconds": 60,
        "threshold": threshold,
    })


def authorizer() -> LocalScheduledEvaluationAuthorizer:
    return LocalScheduledEvaluationAuthorizer(
        producer_scopes={
            PRODUCER: {
                "tenancyId": TENANCY,
                "compartmentId": COMPARTMENT,
                "resourceId": RESOURCE,
                "entityId": ENTITY,
                "sourceId": SOURCE,
            }
        }
    )


def claims(
    candidate: ScheduledDetectionRule,
    *,
    health_payload: dict[str, object] | None = None,
    observation_payloads: list[dict[str, object]] | None = None,
    **changes: object,
) -> dict[str, object]:
    window_start, window_end = evaluation_window(candidate, EVALUATED_AT)
    bound_health = health_payload if health_payload is not None else health()
    bound_observations = (
        observation_payloads
        if observation_payloads is not None
        else [observation()]
    )
    values: dict[str, object] = {
        "tenancyId": TENANCY,
        "compartmentId": COMPARTMENT,
        "producer": PRODUCER,
        "resourceId": RESOURCE,
        "entityId": ENTITY,
        "sourceId": SOURCE,
        "ruleId": candidate.rule_id,
        "ruleVersion": candidate.version,
        "ruleDigest": scheduled_rule_digest(candidate),
        "windowStart": window_start,
        "windowEnd": window_end,
        "healthRef": scheduled_health_reference(bound_health),
        "observationsRef": scheduled_observations_reference(
            bound_observations
        ),
    }
    values.update(changes)
    return values


def health(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "tenancyId": TENANCY,
        "compartmentId": COMPARTMENT,
        "producer": PRODUCER,
        "resourceId": RESOURCE,
        "entityId": ENTITY,
        "sourceId": SOURCE,
        "ruleId": "listener-scheduled",
        "ruleVersion": "2.1",
        "requiredCollectionFresh": True,
        "scheduledTaskSucceeded": True,
        "parserHealthy": True,
    }
    values.update(changes)
    if "evidenceRef" not in changes:
        values["evidenceRef"] = scheduled_health_reference(values)
    return values


def observation(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "tenancyId": TENANCY,
        "compartmentId": COMPARTMENT,
        "producer": PRODUCER,
        "resourceId": RESOURCE,
        "entityId": ENTITY,
        "sourceId": SOURCE,
        "ruleId": "listener-scheduled",
        "ruleVersion": "2.1",
        "eventTime": "2026-07-21T12:01:00Z",
        "ingestTime": "2026-07-21T12:01:05Z",
    }
    values.update(changes)
    return values


class ScheduledDetectionSecurityTests(unittest.TestCase):
    def test_context_requires_the_issuing_local_authorizer_and_detects_tampering(self) -> None:
        candidate = rule()
        with self.assertRaises((TypeError, ValueError, PermissionError)):
            AuthenticatedScheduledEvaluationContext(
                tenancy_id=TENANCY,
                compartment_id=COMPARTMENT,
                producer=PRODUCER,
                resource_id=RESOURCE,
                entity_id=ENTITY,
                source_id=SOURCE,
                rule_id=candidate.rule_id,
                rule_version=candidate.version,
                rule_digest=scheduled_rule_digest(candidate),
                window_start=evaluation_window(candidate, EVALUATED_AT)[0],
                window_end=EVALUATED_AT,
                health_ref=HEALTH_REF,
                observations_ref=scheduled_observations_reference(
                    [observation()]
                ),
                trusted_now=TRUSTED_NOW,
            )

        issuer = authorizer()
        context = issuer.issue(claims(candidate), trusted_now=TRUSTED_NOW)
        with self.assertRaises(PermissionError):
            evaluate_scheduled(
                candidate,
                observations=[observation()],
                evaluated_at=EVALUATED_AT,
                health=health(),
                authenticated_context=context,
                context_verifier=authorizer(),
            )

        object.__setattr__(context, "source_id", "OtherSource")
        with self.assertRaises(PermissionError):
            evaluate_scheduled(
                candidate,
                observations=[observation()],
                evaluated_at=EVALUATED_AT,
                health=health(),
                authenticated_context=context,
                context_verifier=issuer,
            )

    def test_observation_scope_mismatches_are_rejected_and_never_trigger(self) -> None:
        candidate = rule()
        issuer = authorizer()
        context = issuer.issue(claims(candidate), trusted_now=TRUSTED_NOW)
        for field, value in (
            ("tenancyId", "ocid1.tenancy.oc1..attacker"),
            ("compartmentId", "ocid1.compartment.oc1..other"),
            ("resourceId", "ocid1.database.oc1.iad.other"),
            ("entityId", "other-entity"),
            ("sourceId", "OtherSource"),
            ("ruleId", "other-rule"),
            ("ruleVersion", "999"),
        ):
            with self.subTest(field=field):
                result = evaluate_scheduled(
                    candidate,
                    observations=[observation(**{field: value})],
                    evaluated_at=EVALUATED_AT,
                    health=health(),
                    authenticated_context=context,
                    context_verifier=issuer,
                )
                self.assertEqual(result.state, "rejected")
                self.assertFalse(result.triggered)

    def test_health_scope_and_alias_conflicts_are_rejected(self) -> None:
        candidate = rule(kind="absence")
        issuer = authorizer()
        context = issuer.issue(
            claims(candidate, observation_payloads=[]),
            trusted_now=TRUSTED_NOW,
        )
        cases = (
            {"tenancyId": "ocid1.tenancy.oc1..attacker"},
            {"compartmentId": "ocid1.compartment.oc1..other"},
            {"resourceId": "ocid1.database.oc1.iad.other"},
            {"entityId": "other-entity"},
            {"sourceId": "OtherSource"},
            {"ruleId": "other-rule"},
            {"ruleVersion": "999"},
            {"evidenceRef": "object://evidence/sha256:" + "b" * 64},
            {"collectionHealth": False, "requiredCollectionFresh": True},
            {"parserHealth": False, "parserHealthy": True},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                result = evaluate_scheduled(
                    candidate,
                    observations=[],
                    evaluated_at=EVALUATED_AT,
                    health=health(**changes),
                    authenticated_context=context,
                    context_verifier=issuer,
                )
                self.assertEqual(result.state, "rejected")
                self.assertFalse(result.triggered)

    def test_equivalent_rfc3339_offsets_use_the_same_authenticated_window(self) -> None:
        candidate = rule()
        issuer = authorizer()
        evaluated_at = "2026-07-21T08:05:00-04:00"
        trusted_now = "2026-07-21T08:06:00-04:00"
        window_start, window_end = evaluation_window(candidate, evaluated_at)
        context = issuer.issue(
            claims(
                candidate,
                observation_payloads=[
                    observation(
                        eventTime="2026-07-21T08:01:00-04:00",
                        ingestTime="2026-07-21T08:01:05-04:00",
                    )
                ],
                windowStart=window_start,
                windowEnd=window_end,
            ),
            trusted_now=trusted_now,
        )

        result = evaluate_scheduled(
            candidate,
            observations=[
                observation(
                    eventTime="2026-07-21T08:01:00-04:00",
                    ingestTime="2026-07-21T08:01:05-04:00",
                )
            ],
            evaluated_at=evaluated_at,
            health=health(),
            authenticated_context=context,
            context_verifier=issuer,
        )

        self.assertEqual(result.state, "triggered")
        self.assertTrue(result.triggered)
        self.assertEqual(result.window_start, "2026-07-21T11:57:00Z")
        self.assertEqual(result.window_end, "2026-07-21T12:05:00Z")

    def test_rule_window_and_authorized_producer_scope_are_bound(self) -> None:
        candidate = rule()
        issuer = authorizer()
        for change in (
            {"ruleVersion": "999"},
            {"windowStart": "2026-07-21T11:58:00Z"},
            {"windowEnd": "2026-07-21T12:04:00Z"},
        ):
            with self.subTest(change=change):
                context = issuer.issue(
                    claims(candidate, **change),
                    trusted_now=TRUSTED_NOW,
                )
                with self.assertRaises((ValueError, PermissionError)):
                    evaluate_scheduled(
                        candidate,
                        observations=[observation()],
                        evaluated_at=EVALUATED_AT,
                        health=health(),
                        authenticated_context=context,
                        context_verifier=issuer,
                    )

        for change in (
            {"producer": "attacker"},
            {"tenancyId": "ocid1.tenancy.oc1..attacker"},
            {"sourceId": "OtherSource"},
        ):
            with self.subTest(change=change):
                with self.assertRaises((ValueError, PermissionError)):
                    issuer.issue(
                        claims(candidate, **change),
                        trusted_now=TRUSTED_NOW,
                    )

    def test_context_binds_the_complete_rule_definition_not_only_rule_id_and_version(self) -> None:
        original = rule(kind="rate", threshold=1)
        altered = rule(kind="absence", threshold=2)
        issuer = authorizer()
        context = issuer.issue(claims(original), trusted_now=TRUSTED_NOW)
        result = evaluate_scheduled(
            altered,
            observations=[observation()],
            evaluated_at=EVALUATED_AT,
            health=health(),
            authenticated_context=context,
            context_verifier=issuer,
        )
        self.assertEqual(result.state, "rejected")
        self.assertFalse(result.triggered)

    def test_producer_is_required_and_exactly_bound_on_health_and_observation(self) -> None:
        candidate = rule()
        issuer = authorizer()
        context = issuer.issue(claims(candidate), trusted_now=TRUSTED_NOW)
        for payload in (
            health(producer="attacker"),
            health(producer=None),
            observation(producer="attacker"),
            observation(producer=None),
        ):
            with self.subTest(payload=payload):
                result = evaluate_scheduled(
                    candidate,
                    observations=[payload] if "eventTime" in payload else [observation()],
                    evaluated_at=EVALUATED_AT,
                    health=payload if "evidenceRef" in payload else health(),
                    authenticated_context=context,
                    context_verifier=issuer,
                )
                self.assertEqual(result.state, "rejected")
                self.assertFalse(result.triggered)

    def test_health_reference_is_digest_of_exact_health_content(self) -> None:
        candidate = rule()
        unsigned = health()
        signed_ref = scheduled_health_reference(unsigned)
        issuer = authorizer()
        context = issuer.issue(
            claims(candidate, health_payload=unsigned, healthRef=signed_ref),
            trusted_now=TRUSTED_NOW,
        )
        tampered = dict(unsigned)
        tampered["evidenceRef"] = signed_ref
        tampered["parserHealthy"] = False
        # A changed boolean under the same pointer must not be accepted as the
        # original health assertion (or silently become inconclusive).
        result = evaluate_scheduled(
            candidate,
            observations=[observation()],
            evaluated_at=EVALUATED_AT,
            health=tampered,
            authenticated_context=context,
            context_verifier=issuer,
        )
        self.assertEqual(result.state, "rejected")
        self.assertFalse(result.triggered)

    def test_context_binds_exact_observation_sequence_reference_and_digest(self) -> None:
        candidate = rule()
        observations = [observation()]
        observation_ref = scheduled_observations_reference(observations)
        issuer = authorizer()
        context = issuer.issue(
            claims(candidate, observationsRef=observation_ref),
            trusted_now=TRUSTED_NOW,
        )
        altered = [observation(eventTime="2026-07-21T12:02:00Z")]
        result = evaluate_scheduled(
            candidate,
            observations=altered,
            evaluated_at=EVALUATED_AT,
            health=health(),
            authenticated_context=context,
            context_verifier=issuer,
        )
        self.assertEqual(result.state, "rejected")
        self.assertFalse(result.triggered)

    def test_observation_integrity_is_rejected_even_when_health_is_unhealthy(self) -> None:
        candidate = rule()
        issuer = authorizer()
        unhealthy = health(parserHealthy=False)
        original = [observation()]
        context = issuer.issue(
            claims(
                candidate,
                health_payload=unhealthy,
                observation_payloads=original,
            ),
            trusted_now=TRUSTED_NOW,
        )

        tampered = [
            observation(
                producer="attacker",
                eventTime="2026-07-21T12:02:00Z",
            )
        ]
        result = evaluate_scheduled(
            candidate,
            observations=tampered,
            evaluated_at=EVALUATED_AT,
            health=unhealthy,
            authenticated_context=context,
            context_verifier=issuer,
        )

        self.assertEqual(result.state, "rejected")
        self.assertFalse(result.triggered)

    def test_immutable_mapping_inputs_have_the_same_canonical_content_address(self) -> None:
        candidate = rule()
        immutable_health = MappingProxyType(health())
        immutable_observations = (MappingProxyType(observation()),)
        issuer = authorizer()
        context = issuer.issue(
            claims(
                candidate,
                health_payload=immutable_health,  # type: ignore[arg-type]
                observation_payloads=list(immutable_observations),  # type: ignore[arg-type]
            ),
            trusted_now=TRUSTED_NOW,
        )

        result = evaluate_scheduled(
            candidate,
            observations=immutable_observations,
            evaluated_at=EVALUATED_AT,
            health=immutable_health,
            authenticated_context=context,
            context_verifier=issuer,
        )

        self.assertEqual(result.state, "triggered")
        self.assertTrue(result.triggered)

    def test_subclass_noop_verify_cannot_bypass_issuer_and_tamper_checks(self) -> None:
        class NoopAuthorizer(LocalScheduledEvaluationAuthorizer):
            def verify(self, context, *, trusted_now=None):
                return None

        issuer = authorizer()
        context = issuer.issue(claims(rule()), trusted_now=TRUSTED_NOW)
        bypass = NoopAuthorizer(producer_scopes={PRODUCER: {
            "tenancyId": TENANCY, "compartmentId": COMPARTMENT, "resourceId": RESOURCE,
            "entityId": ENTITY, "sourceId": SOURCE,
        }})
        with self.assertRaises((TypeError, PermissionError)):
            evaluate_scheduled(
                rule(), observations=[observation()], evaluated_at=EVALUATED_AT,
                health=health(), authenticated_context=context, context_verifier=bypass,
            )

    def test_rule_subclass_cannot_override_the_canonical_definition_digest(self) -> None:
        original = rule(threshold=2)

        class ForgedRule(ScheduledDetectionRule):
            def to_dict(self):
                return original.to_dict()

        forged = ForgedRule(
            rule_id=original.rule_id,
            version=original.version,
            kind=original.kind,
            frequency_seconds=original.frequency_seconds,
            late_arrival_allowance_seconds=original.late_arrival_allowance_seconds,
            overlap_seconds=original.overlap_seconds,
            threshold=1,
        )
        issuer = authorizer()
        context = issuer.issue(
            claims(original),
            trusted_now=TRUSTED_NOW,
        )

        with self.assertRaises(TypeError):
            evaluate_scheduled(
                forged,
                observations=[observation()],
                evaluated_at=EVALUATED_AT,
                health=health(),
                authenticated_context=context,
                context_verifier=issuer,
            )

    def test_direct_rule_construction_cannot_bypass_rule_invariants(self) -> None:
        base = {
            "rule_id": "listener-scheduled",
            "version": "2.1",
            "kind": "rate",
            "frequency_seconds": 300,
            "late_arrival_allowance_seconds": 120,
            "overlap_seconds": 60,
            "threshold": 1,
        }
        for changes in (
            {"kind": "arbitrary"},
            {"frequency_seconds": 600},
            {"late_arrival_allowance_seconds": -1},
            {"overlap_seconds": 0},
            {"threshold": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ScheduledDetectionRule(**{**base, **changes})

    def test_mapping_method_overrides_cannot_diverge_from_attested_content(self) -> None:
        class SplitHealth(dict):
            def __getitem__(self, key):
                if key in {
                    "requiredCollectionFresh",
                    "scheduledTaskSucceeded",
                    "parserHealthy",
                }:
                    return True
                return super().__getitem__(key)

        absence = rule(kind="absence")
        unhealthy = SplitHealth(health(requiredCollectionFresh=False))
        issuer = authorizer()
        context = issuer.issue(
            claims(
                absence,
                health_payload=unhealthy,
                observation_payloads=[],
            ),
            trusted_now=TRUSTED_NOW,
        )
        health_result = evaluate_scheduled(
            absence,
            observations=[],
            evaluated_at=EVALUATED_AT,
            health=unhealthy,
            authenticated_context=context,
            context_verifier=issuer,
        )
        self.assertEqual(health_result.state, "inconclusive")
        self.assertFalse(health_result.triggered)

        class SplitObservation(dict):
            def get(self, key, default=None):
                if key == "eventTime":
                    return "2026-07-21T12:01:00Z"
                if key == "ingestTime":
                    return "2026-07-21T12:01:05Z"
                return super().get(key, default)

        rate = rule()
        outside = SplitObservation(
            observation(
                eventTime="2026-07-21T11:00:00Z",
                ingestTime="2026-07-21T11:00:05Z",
            )
        )
        issuer = authorizer()
        context = issuer.issue(
            claims(rate, observation_payloads=[outside]),
            trusted_now=TRUSTED_NOW,
        )
        observation_result = evaluate_scheduled(
            rate,
            observations=[outside],
            evaluated_at=EVALUATED_AT,
            health=health(),
            authenticated_context=context,
            context_verifier=issuer,
        )
        self.assertFalse(observation_result.triggered)
        self.assertEqual(observation_result.state, "not_triggered")

    def test_exact_rule_instance_cannot_shadow_its_canonical_serializer(self) -> None:
        original = rule(threshold=2)
        forged = rule(threshold=1)
        object.__setattr__(
            forged,
            "to_dict",
            lambda: original.to_dict(),
        )
        issuer = authorizer()
        context = issuer.issue(
            claims(original),
            trusted_now=TRUSTED_NOW,
        )

        result = evaluate_scheduled(
            forged,
            observations=[observation()],
            evaluated_at=EVALUATED_AT,
            health=health(),
            authenticated_context=context,
            context_verifier=issuer,
        )

        self.assertEqual(result.state, "rejected")
        self.assertFalse(result.triggered)

    def test_exact_context_instance_cannot_shadow_attested_serialization(self) -> None:
        candidate = rule()
        issuer = authorizer()
        context = issuer.issue(
            claims(candidate),
            trusted_now=TRUSTED_NOW,
        )
        original = context.to_dict()
        object.__setattr__(context, "source_id", "OtherSource")
        object.__setattr__(context, "to_dict", lambda: original)

        with self.assertRaises(PermissionError):
            evaluate_scheduled(
                candidate,
                observations=[observation(sourceId="OtherSource")],
                evaluated_at=EVALUATED_AT,
                health=health(sourceId="OtherSource"),
                authenticated_context=context,
                context_verifier=issuer,
            )

if __name__ == "__main__":
    unittest.main()
