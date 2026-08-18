"""Shared local-only authenticated fixtures for scheduled-rule tests."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from oci_aiops_demo.scheduled_detection_rules import (
    LocalScheduledEvaluationAuthorizer,
    ScheduledDetectionRule,
    evaluation_window,
    scheduled_health_reference,
    scheduled_observations_reference,
    scheduled_rule_digest,
)


TENANCY = "ocid1.tenancy.oc1..scheduled-fixture"
COMPARTMENT = "ocid1.compartment.oc1..scheduled-fixture"
RESOURCE = "ocid1.database.oc1.iad.scheduled-fixture"
ENTITY = "log-analytics-entity-fixture"
SOURCE = "TNSAlertLogSource"
PRODUCER = "local.scheduled-fixture"
HEALTH_REF = "object://evidence/sha256:" + "d" * 64


def _authorizer() -> LocalScheduledEvaluationAuthorizer:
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


def scope_fields(rule: ScheduledDetectionRule) -> dict[str, str]:
    return {
        "tenancyId": TENANCY,
        "compartmentId": COMPARTMENT,
        "producer": PRODUCER,
        "resourceId": RESOURCE,
        "entityId": ENTITY,
        "sourceId": SOURCE,
        "ruleId": rule.rule_id,
        "ruleVersion": rule.version,
    }


def authenticated_evaluation(
    rule: ScheduledDetectionRule,
    *,
    evaluated_at: str,
    trusted_now: str,
    health: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    issuer = _authorizer()
    window_start, window_end = evaluation_window(rule, evaluated_at)
    context = issuer.issue(
        {
            **scope_fields(rule),
            "ruleDigest": scheduled_rule_digest(rule),
            "windowStart": window_start,
            "windowEnd": window_end,
            "healthRef": scheduled_health_reference(health),
            "observationsRef": scheduled_observations_reference(observations),
        },
        trusted_now=trusted_now,
    )
    return {
        "authenticated_context": context,
        "context_verifier": issuer,
        "trusted_now": trusted_now,
    }


def scoped_health(
    rule: ScheduledDetectionRule,
    values: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload = {
        **scope_fields(rule),
        **dict(values or {}),
    }
    if "evidenceRef" not in payload:
        payload["evidenceRef"] = scheduled_health_reference(payload)
    return payload


def scoped_observations(
    rule: ScheduledDetectionRule,
    observations: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    return [
        {
            **scope_fields(rule),
            **dict(observation),
        }
        for observation in observations
    ]


def scheduled_inputs(
    rule: ScheduledDetectionRule,
    *,
    observations: Sequence[Mapping[str, Any]],
    health: Mapping[str, Any],
    evaluated_at: str,
    trusted_now: str,
) -> dict[str, Any]:
    """Build one internally consistent authenticated local evaluation fixture."""

    scoped_observation_values = scoped_observations(rule, observations)
    scoped_health_value = scoped_health(rule, health)
    return {
        "observations": scoped_observation_values,
        "health": scoped_health_value,
        **authenticated_evaluation(
            rule,
            evaluated_at=evaluated_at,
            trusted_now=trusted_now,
            health=scoped_health_value,
            observations=scoped_observation_values,
        ),
    }
