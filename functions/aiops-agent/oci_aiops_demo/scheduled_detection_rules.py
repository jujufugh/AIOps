"""Local PRD02 five-minute saved-search evaluation contract.

This module does not authenticate an OCI principal or execute a Log Analytics
query. Its local authorizer models the scope a future trusted query adapter
must inject and cross-binds that scope to the rule, window, health evidence,
and every observation before a detection can trigger.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import re
from threading import RLock
from typing import Any, Mapping, Sequence

from .canonical_json import canonicalize
from .safety import validate_controlled_reference


_KINDS = frozenset({"rate", "sequence", "flapping", "absence", "recurrence"})
_CONTEXT_TOKEN = object()
_POLICY_SCOPE_FIELDS = (
    "tenancyId",
    "compartmentId",
    "resourceId",
    "entityId",
    "sourceId",
)
_BOUND_SCOPE_FIELDS = (
    ("tenancyId", "tenancy_id"),
    ("compartmentId", "compartment_id"),
    ("resourceId", "resource_id"),
    ("entityId", "entity_id"),
    ("sourceId", "source_id"),
    ("producer", "producer"),
    ("ruleId", "rule_id"),
    ("ruleVersion", "rule_version"),
)


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non-empty")
    return value


def _render_timestamp(value: Any, name: str) -> str:
    if isinstance(value, datetime):
        parsed = value
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{name} must include timezone")
    else:
        parsed = _parse_timestamp(value, name)
    return (
        parsed.astimezone(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True, init=False)
class AuthenticatedScheduledEvaluationContext:
    """LOCAL-ONLY query/evaluation scope issued by one configured authorizer."""

    tenancy_id: str
    compartment_id: str
    producer: str
    resource_id: str
    entity_id: str
    source_id: str
    rule_id: str
    rule_version: str
    window_start: str
    window_end: str
    health_ref: str
    rule_digest: str
    observations_ref: str
    trusted_now: str

    def __init__(self, *args: Any, _token: Any = None, **kwargs: Any) -> None:
        if _token is not _CONTEXT_TOKEN:
            raise TypeError(
                "AuthenticatedScheduledEvaluationContext must be issued by "
                "LocalScheduledEvaluationAuthorizer"
            )
        names = (
            "tenancy_id",
            "compartment_id",
            "producer",
            "resource_id",
            "entity_id",
            "source_id",
            "rule_id",
            "rule_version",
            "window_start",
            "window_end",
            "health_ref",
            "rule_digest",
            "observations_ref",
            "trusted_now",
        )
        values = dict(zip(names, args))
        values.update(kwargs)
        if set(values) != set(names):
            raise TypeError("scheduled evaluation context fields are incomplete")
        for name in names:
            object.__setattr__(self, name, values[name])
        self.__post_init__()

    def __post_init__(self) -> None:
        for name in (
            "tenancy_id",
            "compartment_id",
            "producer",
            "resource_id",
            "entity_id",
            "source_id",
            "rule_id",
            "rule_version",
        ):
            object.__setattr__(self, name, _string(getattr(self, name), name))
        start = _parse_timestamp(self.window_start, "windowStart")
        end = _parse_timestamp(self.window_end, "windowEnd")
        trusted = _parse_timestamp(self.trusted_now, "trusted_now")
        if start >= end or end > trusted:
            raise ValueError("scheduled evaluation window is outside the trusted clock")
        object.__setattr__(
            self,
            "window_start",
            _render_timestamp(start, "windowStart"),
        )
        object.__setattr__(
            self,
            "window_end",
            _render_timestamp(end, "windowEnd"),
        )
        object.__setattr__(
            self,
            "trusted_now",
            _render_timestamp(trusted, "trusted_now"),
        )
        if not validate_controlled_reference(self.health_ref, strict=True):
            raise ValueError("healthRef must be an immutable evidence reference")
        if not isinstance(self.rule_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", self.rule_digest):
            raise ValueError("ruleDigest must be a lowercase SHA-256 digest")
        if not validate_controlled_reference(self.observations_ref, strict=True):
            raise ValueError("observationsRef must be an immutable evidence reference")
        object.__setattr__(
            self,
            "_attestation",
            hashlib.sha256(
                canonicalize(
                    AuthenticatedScheduledEvaluationContext.to_dict(self)
                )
            ).hexdigest(),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "tenancyId": self.tenancy_id,
            "compartmentId": self.compartment_id,
            "producer": self.producer,
            "resourceId": self.resource_id,
            "entityId": self.entity_id,
            "sourceId": self.source_id,
            "ruleId": self.rule_id,
            "ruleVersion": self.rule_version,
            "windowStart": self.window_start,
            "windowEnd": self.window_end,
            "healthRef": self.health_ref,
            "ruleDigest": self.rule_digest,
            "observationsRef": self.observations_ref,
            "trustedNow": self.trusted_now,
        }

    def assert_attested(self) -> None:
        expected = hashlib.sha256(
            canonicalize(
                AuthenticatedScheduledEvaluationContext.to_dict(self)
            )
        ).hexdigest()
        if getattr(self, "_attestation", None) != expected:
            raise PermissionError("scheduled evaluation context is altered")


class LocalScheduledEvaluationAuthorizer:
    """LOCAL-ONLY scope issuer; it is not production OCI authentication."""

    def __init__(
        self,
        *,
        producer_scopes: Mapping[str, Mapping[str, str]],
    ) -> None:
        if not isinstance(producer_scopes, Mapping) or not producer_scopes:
            raise ValueError("producer_scopes must be a non-empty mapping")
        policies: dict[str, dict[str, str]] = {}
        for producer, scope in producer_scopes.items():
            producer_name = _string(producer, "producer")
            if not isinstance(scope, Mapping) or set(scope) != set(
                _POLICY_SCOPE_FIELDS
            ):
                raise ValueError(
                    "each producer scope must contain the exact target fields"
                )
            policies[producer_name] = {
                field: _string(scope[field], f"producer scope {field}")
                for field in _POLICY_SCOPE_FIELDS
            }
        self._producer_scopes = policies
        self._issued: dict[int, str] = {}
        self._lock = RLock()

    def issue(
        self,
        claims: Mapping[str, Any],
        *,
        trusted_now: Any,
    ) -> AuthenticatedScheduledEvaluationContext:
        names = {
            "tenancyId": "tenancy_id",
            "compartmentId": "compartment_id",
            "producer": "producer",
            "resourceId": "resource_id",
            "entityId": "entity_id",
            "sourceId": "source_id",
            "ruleId": "rule_id",
            "ruleVersion": "rule_version",
            "windowStart": "window_start",
            "windowEnd": "window_end",
            "healthRef": "health_ref",
            "ruleDigest": "rule_digest",
            "observationsRef": "observations_ref",
        }
        if not isinstance(claims, Mapping) or set(claims) != set(names):
            raise ValueError("claims must contain the exact evaluation fields")
        producer = claims["producer"]
        if not isinstance(producer, str) or producer not in self._producer_scopes:
            raise PermissionError("scheduled evaluation producer is not trusted")
        policy = self._producer_scopes[producer]
        if any(claims[field] != policy[field] for field in _POLICY_SCOPE_FIELDS):
            raise PermissionError("producer is not authorized for evaluation scope")
        context = AuthenticatedScheduledEvaluationContext(
            **{internal: claims[external] for external, internal in names.items()},
            trusted_now=trusted_now,
            _token=_CONTEXT_TOKEN,
        )
        digest = hashlib.sha256(
            canonicalize(
                AuthenticatedScheduledEvaluationContext.to_dict(context)
            )
        ).hexdigest()
        with self._lock:
            self._issued[id(context)] = digest
        return context

    def verify(
        self,
        context: AuthenticatedScheduledEvaluationContext,
        *,
        trusted_now: Any = None,
    ) -> None:
        if not isinstance(context, AuthenticatedScheduledEvaluationContext):
            raise TypeError("authenticated scheduled evaluation context is required")
        AuthenticatedScheduledEvaluationContext.assert_attested(context)
        digest = hashlib.sha256(
            canonicalize(
                AuthenticatedScheduledEvaluationContext.to_dict(context)
            )
        ).hexdigest()
        with self._lock:
            if self._issued.get(id(context)) != digest:
                raise PermissionError(
                    "scheduled evaluation context was not issued by this verifier"
                )
        if (
            trusted_now is not None
            and _render_timestamp(trusted_now, "trusted_now")
            != context.trusted_now
        ):
            raise PermissionError("scheduled evaluation trusted clock mismatch")


@dataclass(frozen=True)
class ScheduledDetectionRule:
    rule_id: str
    version: str
    kind: str
    frequency_seconds: int
    late_arrival_allowance_seconds: int
    overlap_seconds: int
    threshold: int

    def __post_init__(self) -> None:
        _string(self.rule_id, "id")
        _string(self.version, "version")
        if self.kind not in _KINDS:
            raise ValueError("kind is not supported")
        if (
            type(self.frequency_seconds) is not int
            or self.frequency_seconds != 300
        ):
            raise ValueError("frequencySeconds must be exactly 300 seconds")
        if (
            type(self.late_arrival_allowance_seconds) is not int
            or self.late_arrival_allowance_seconds < 0
        ):
            raise ValueError("late-arrival allowance must be non-negative")
        if type(self.overlap_seconds) is not int or self.overlap_seconds <= 0:
            raise ValueError("overlap must be positive")
        if type(self.threshold) is not int or self.threshold <= 0:
            raise ValueError("threshold must be positive")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ScheduledDetectionRule":
        frequency = data.get("frequencySeconds")
        delay = data.get("lateArrivalAllowanceSeconds")
        overlap = data.get("overlapSeconds")
        threshold = data.get("threshold")
        kind = _string(data.get("kind"), "kind")
        if kind not in _KINDS:
            raise ValueError("kind is not supported")
        if not isinstance(frequency, int) or isinstance(frequency, bool) or frequency != 300:
            raise ValueError("frequencySeconds must be exactly 300 seconds")
        if not isinstance(delay, int) or isinstance(delay, bool) or delay < 0:
            raise ValueError("late-arrival allowance must be non-negative")
        if (
            not isinstance(overlap, int)
            or isinstance(overlap, bool)
            or overlap <= 0
        ):
            raise ValueError("overlap must be positive")
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold <= 0:
            raise ValueError("threshold must be positive")
        return cls(_string(data.get("id"), "id"), _string(data.get("version"), "version"), kind, frequency, delay, overlap, threshold)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id, "version": self.version, "kind": self.kind,
            "frequencySeconds": self.frequency_seconds,
            "lateArrivalAllowanceSeconds": self.late_arrival_allowance_seconds,
            "overlapSeconds": self.overlap_seconds, "threshold": self.threshold,
        }


def scheduled_rule_digest(rule: ScheduledDetectionRule) -> str:
    if type(rule) is not ScheduledDetectionRule:
        raise TypeError("rule must be the exact ScheduledDetectionRule type")
    return hashlib.sha256(
        canonicalize(ScheduledDetectionRule.to_dict(rule))
    ).hexdigest()


def _plain_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [_plain_json(item) for item in value]
    return value


def _object_reference(value: Any, *, excluded_key: str | None = None) -> str:
    if isinstance(value, Mapping):
        value = {
            key: _plain_json(item)
            for key, item in value.items()
            if key != excluded_key
        }
    else:
        value = _plain_json(value)
    return (
        "object://evidence/sha256:"
        + hashlib.sha256(canonicalize(value)).hexdigest()
    )


def scheduled_health_reference(health: Mapping[str, Any]) -> str:
    if not isinstance(health, Mapping):
        raise TypeError("health must be an object")
    return _object_reference(health, excluded_key="evidenceRef")


def scheduled_observations_reference(observations: Sequence[Mapping[str, Any]]) -> str:
    if not isinstance(observations, Sequence) or isinstance(observations, (str, bytes)):
        raise TypeError("observations must be a sequence")
    if any(not isinstance(observation, Mapping) for observation in observations):
        raise TypeError("observations must contain objects")
    return _object_reference({"observations": list(observations)})


@dataclass(frozen=True)
class ScheduledDetectionResult:
    state: str
    triggered: bool
    matched_count: int = 0
    window_start: str = ""
    window_end: str = ""
    reason: str = ""


def evaluation_window(rule: ScheduledDetectionRule, evaluated_at: str) -> tuple[str, str]:
    end = _parse_timestamp(evaluated_at, "evaluated_at").astimezone(timezone.utc)
    start = end - timedelta(seconds=rule.frequency_seconds + rule.late_arrival_allowance_seconds + rule.overlap_seconds)
    return (
        _render_timestamp(start, "window_start"),
        _render_timestamp(end, "window_end"),
    )


def evaluate_absence(
    rule: ScheduledDetectionRule,
    *,
    observed_count: int | None = None,
    required_collection_fresh: bool | None = None,
    observations: Sequence[Mapping[str, Any]] | None = None,
    evaluated_at: str | None = None,
    health: Mapping[str, Any] | None = None,
    trusted_now: str | None = None,
    authenticated_context: AuthenticatedScheduledEvaluationContext | None = None,
    context_verifier: LocalScheduledEvaluationAuthorizer | None = None,
) -> ScheduledDetectionResult:
    """Compatibility entry point for absence evaluation.

    The former helper accepted a caller-supplied integer and one boolean,
    which bypassed parser/collector health and trusted-clock validation.  New
    callers pass the complete saved-search inputs and are delegated to
    :func:`evaluate_scheduled`.  The legacy shape is retained only as a
    fail-closed migration seam: it cannot trigger without a trusted clock and
    rejects bool-as-int counts.
    """
    if rule.kind not in {"absence", "flapping", "rate", "sequence", "recurrence"}:
        raise ValueError("unsupported rule kind")
    complete_inputs = any(value is not None for value in (observations, evaluated_at, health))
    if complete_inputs:
        if (
            observations is None
            or evaluated_at is None
            or health is None
            or authenticated_context is None
            or context_verifier is None
        ):
            return ScheduledDetectionResult("inconclusive", False, reason="complete scheduled inputs are required")
        return evaluate_scheduled(
            rule,
            observations=observations,
            evaluated_at=evaluated_at,
            health=health,
            trusted_now=trusted_now,
            authenticated_context=authenticated_context,
            context_verifier=context_verifier,
        )
    if trusted_now is None:
        return ScheduledDetectionResult("inconclusive", False, reason="trusted_now is required")
    if isinstance(observed_count, bool) or not isinstance(observed_count, int) or observed_count < 0:
        return ScheduledDetectionResult("rejected", False, reason="observed_count must be a non-negative integer")
    # Even with a trusted clock, the scalar compatibility shape has no proof
    # of scheduled-task success or parser health.  Never let it trigger.
    return ScheduledDetectionResult(
        "inconclusive",
        False,
        reason="complete observations, evaluation window, and collection/parser health are required",
    )


def describe_rule(rule: ScheduledDetectionRule) -> str:
    """Return the versioned, local evaluation logic for an audit record."""
    logic = {
        "rate": f"rate triggers when at least {rule.threshold} observations occur in the evaluated window",
        "sequence": f"sequence triggers when ordered sequence indexes 1 through {rule.threshold} occur in the evaluated window",
        "flapping": f"flapping triggers when at least {rule.threshold} state transitions occur in the evaluated window",
        "absence": "absence triggers only when no observations occur and all required collection health is fresh",
        "recurrence": f"recurrence triggers when one signature occurs at least {rule.threshold} times in the evaluated window",
    }
    return f"{rule.rule_id}@{rule.version} {rule.kind}: {logic[rule.kind]}"


def _parse_timestamp(value: Any, field: str) -> datetime:
    text = _string(value, field)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return parsed


def _scope_mismatch(
    value: Mapping[str, Any],
    context: AuthenticatedScheduledEvaluationContext,
) -> str | None:
    for external, internal in _BOUND_SCOPE_FIELDS:
        if value.get(external) != getattr(context, internal):
            return external
    return None


def _health_status(
    health: Mapping[str, Any] | None,
    context: AuthenticatedScheduledEvaluationContext,
) -> tuple[str, str]:
    # A saved-search result is not complete evidence unless every required
    # health signal is present.  ``None`` remains the local compatibility
    # mode used by the original pure evaluator; callers crossing an ingress
    # boundary must pass an explicit health object.
    if health is None:
        return "inconclusive", "collection health is missing"
    if not isinstance(health, Mapping):
        return "rejected", "collection health must be an object"
    mismatch = _scope_mismatch(health, context)
    if mismatch is not None:
        return (
            "rejected",
            f"collection health {mismatch} does not match evaluation scope",
        )
    evidence_ref = health.get("evidenceRef")
    try:
        content_ref = scheduled_health_reference(health)
    except (TypeError, ValueError):
        return "rejected", "collection health is not canonical JSON"
    if (
        evidence_ref != context.health_ref
        or not validate_controlled_reference(evidence_ref, strict=True)
        or content_ref != context.health_ref
    ):
        return (
            "rejected",
            "collection health evidenceRef does not match evaluation scope",
        )
    required = {
        "requiredCollectionFresh": "requiredCollectionFresh",
        "scheduledTaskSucceeded": "scheduledTaskSucceeded",
        "parserHealthy": "parserHealthy",
    }
    # Accept the source-facing aliases, but never silently default an absent
    # field to healthy.  ``unknown`` is an explicit inconclusive state.
    aliases = {"collectionHealth": "requiredCollectionFresh", "parserHealth": "parserHealthy"}
    for alias, canonical in aliases.items():
        if (
            alias in health
            and canonical in health
            and health[alias] != health[canonical]
        ):
            return (
                "rejected",
                f"inconsistent health aliases: {alias}/{canonical}",
            )
    values: dict[str, bool] = {}
    for key, canonical in aliases.items():
        if key in health:
            value = health[key]
            if not isinstance(value, bool):
                return "inconclusive", f"{key} is unknown"
            values[canonical] = value
    for key in required:
        if key in health:
            value = health[key]
            if not isinstance(value, bool):
                return "inconclusive", f"{key} is unknown"
            values[key] = value
    missing = next((key for key in required if key not in values), None)
    if missing is not None:
        return "inconclusive", f"{missing} is missing"
    failed = next((key for key, value in values.items() if not value), None)
    if failed is not None:
        return "inconclusive", f"{failed} is not sufficient"
    return "healthy", ""


def _window_observations(
    observations: Sequence[Mapping[str, Any]], start: datetime, end: datetime,
    trusted_now: datetime,
    context: AuthenticatedScheduledEvaluationContext,
) -> list[tuple[datetime, Mapping[str, Any]]]:
    included: list[tuple[datetime, Mapping[str, Any]]] = []
    for observation in observations:
        if not isinstance(observation, Mapping):
            raise ValueError("observations must be objects")
        mismatch = _scope_mismatch(observation, context)
        if mismatch is not None:
            raise ValueError(
                f"observation {mismatch} does not match evaluation scope"
            )
        event_time = _parse_timestamp(observation.get("eventTime"), "observation.eventTime")
        ingest_time = _parse_timestamp(observation.get("ingestTime"), "observation.ingestTime")
        if event_time > ingest_time or ingest_time > trusted_now or event_time > trusted_now:
            raise ValueError("observation timestamps are outside the trusted ordering bound")
        if start <= event_time <= end:
            included.append((event_time, observation))
    return sorted(included, key=lambda item: item[0])


def evaluate_scheduled(
    rule: ScheduledDetectionRule,
    *,
    observations: Sequence[Mapping[str, Any]],
    evaluated_at: str,
    health: Mapping[str, Any],
    authenticated_context: AuthenticatedScheduledEvaluationContext,
    context_verifier: LocalScheduledEvaluationAuthorizer,
    trusted_now: str | None = None,
) -> ScheduledDetectionResult:
    """Evaluate the five PRD02 rule kinds against a bounded local window.

    This is an executable contract for a saved-search result, not an OCI query
    executor.  Required collection, task, or parser-health failures are always
    inconclusive; optional-source state is intentionally outside this input.
    """
    if type(rule) is not ScheduledDetectionRule:
        raise TypeError("rule must be the exact ScheduledDetectionRule type")
    if type(context_verifier) is not LocalScheduledEvaluationAuthorizer:
        raise TypeError("context_verifier must be the exact local scheduled authorizer type")
    if type(authenticated_context) is not AuthenticatedScheduledEvaluationContext:
        raise TypeError("authenticated_context must be the exact context type")
    LocalScheduledEvaluationAuthorizer.verify(
        context_verifier,
        authenticated_context,
        trusted_now=trusted_now,
    )
    if authenticated_context.rule_digest != scheduled_rule_digest(rule):
        return ScheduledDetectionResult("rejected", False, reason="scheduled rule definition digest mismatch")
    window_start, window_end = evaluation_window(rule, evaluated_at)
    if (
        authenticated_context.rule_id != rule.rule_id
        or authenticated_context.rule_version != rule.version
        or authenticated_context.window_start != window_start
        or authenticated_context.window_end != window_end
    ):
        raise PermissionError(
            "scheduled evaluation context does not match rule or window"
        )
    end = _parse_timestamp(window_end, "evaluated_at")
    start = _parse_timestamp(window_start, "window_start")

    # The evaluation clock is security-sensitive: deriving it from the
    # untrusted evaluation request would allow future observations to trigger.
    trusted = _parse_timestamp(
        authenticated_context.trusted_now,
        "trusted_now",
    )
    if trusted < end:
        return ScheduledDetectionResult("inconclusive", False, window_start=window_start, window_end=window_end,
                                        reason="trusted_now precedes evaluation")
    try:
        if (
            not isinstance(observations, Sequence)
            or isinstance(observations, (str, bytes))
            or any(
                not isinstance(observation, Mapping)
                for observation in observations
            )
        ):
            raise TypeError("observations must contain objects")
        observation_snapshots = [
            _plain_json(observation)
            for observation in observations
        ]
        health_snapshot = (
            _plain_json(health)
            if isinstance(health, Mapping)
            else health
        )
        observations_ref = scheduled_observations_reference(
            observation_snapshots
        )
    except (TypeError, ValueError):
        return ScheduledDetectionResult(
            "rejected",
            False,
            window_start=window_start,
            window_end=window_end,
            reason="observations are not canonical JSON",
        )
    if observations_ref != authenticated_context.observations_ref:
        return ScheduledDetectionResult("rejected", False, window_start=window_start, window_end=window_end,
                                        reason="observation sequence reference mismatch")
    try:
        matched = _window_observations(
            observation_snapshots,
            start,
            end,
            trusted,
            authenticated_context,
        )
    except ValueError as exc:
        return ScheduledDetectionResult("rejected", False, window_start=window_start, window_end=window_end,
                                        reason=str(exc))
    health_state, reason = _health_status(
        health_snapshot,
        authenticated_context,
    )
    if health_state != "healthy":
        return ScheduledDetectionResult(
            health_state,
            False,
            window_start=window_start,
            window_end=window_end,
            reason=reason,
        )
    count = len(matched)
    triggered = False
    if rule.kind == "absence":
        triggered = count == 0
    elif rule.kind == "rate":
        triggered = count >= rule.threshold
    elif rule.kind == "recurrence":
        signatures: dict[str, int] = {}
        for _, item in matched:
            signature = _string(item.get("signature"), "observation.signature")
            signatures[signature] = signatures.get(signature, 0) + 1
        triggered = any(value >= rule.threshold for value in signatures.values())
    elif rule.kind == "sequence":
        indexes = []
        for _, item in matched:
            index = item.get("sequenceIndex")
            if not isinstance(index, int) or isinstance(index, bool) or index <= 0:
                raise ValueError("observation.sequenceIndex must be a positive integer")
            indexes.append(index)
        expected = 1
        for index in indexes:
            if index == expected:
                expected += 1
                if expected > rule.threshold:
                    break
        triggered = expected > rule.threshold
    elif rule.kind == "flapping":
        states = [_string(item.get("state"), "observation.state") for _, item in matched]
        transitions = sum(left != right for left, right in zip(states, states[1:]))
        triggered = transitions >= rule.threshold
    else:  # Defensive; construction prevents an unsupported kind.
        raise ValueError("unsupported rule kind")
    return ScheduledDetectionResult(
        "triggered" if triggered else "not_triggered", triggered, count,
        window_start, window_end, describe_rule(rule),
    )
