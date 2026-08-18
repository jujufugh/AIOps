"""Deterministic assessment helpers for the database evidence fabric.

These functions deliberately operate on small dictionaries.  They do not make
OCI calls or retain the content of observations; callers can therefore use them
at collection and workflow boundaries without introducing side effects.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping


_PRECEDENCE = ["dbm", "database-events", "events", "log-analytics", "topology", "ops-insights", "sql-insights", "awr", "addm"]


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def _now(value: Any) -> datetime:
    return _time(value) or datetime.now(timezone.utc)


def assess_log_analytics_source(source: Mapping[str, Any], *, now: Any = None) -> dict[str, Any]:
    """Assess source identity, deployment coverage, result state and freshness."""
    source_name = source.get("source")
    entity = source.get("entity")
    parser = source.get("parser")
    # Eligibility is deliberately fail-closed.  A skipped, unverified, malformed,
    # or future-dated observation must never be treated as a usable source.
    status = str(source.get("collectionStatus", "")).lower()
    verification = str(source.get("verificationStatus", "verified")).lower()
    eligible = bool(
        isinstance(source_name, str) and source_name.strip()
        and isinstance(entity, str) and entity.strip()
        and isinstance(parser, str) and parser.strip()
        and source.get("deploymentCoverage") is True
        and status not in {"skipped", "skip", "not_collected"}
        and verification in {"verified", "valid", ""}
    )

    result_invalid = False
    if status in {"skipped", "skip", "not_collected"}:
        result_state = "skipped_collection"
    else:
        try:
            count = int(source.get("resultCount", 0) or 0)
        except (TypeError, ValueError):
            count = 0
            result_invalid = True
        if count < 0:
            result_invalid = True
        result_state = "zero_results" if count == 0 else "results"
        if result_invalid:
            result_state = "invalid"

    reference = _now(now)
    available = _time(source.get("availableAt"))
    observed = _time(source.get("observedAt"))
    try:
        window_minutes = float(source.get("searchWindowMinutes", 5) or 5)
    except (TypeError, ValueError):
        window_minutes = 5.0
    window_minutes = max(window_minutes, 0.0)
    available_age = None if available is None else max((reference - available).total_seconds() / 60, 0.0)
    observed_age = None if observed is None else max((reference - observed).total_seconds() / 60, 0.0)
    # A result observed outside the requested window is late even when the
    # collector delivered it moments ago (the common overlap/backfill case).
    age_minutes = max((value for value in (available_age, observed_age) if value is not None), default=None)
    freshness = "unknown"
    if available is not None and available > reference or observed is not None and observed > reference:
        freshness = "future"
    elif available is not None:
        freshness = "fresh" if age_minutes <= window_minutes else "late"
    if available is None or observed is None:
        freshness = "invalid"
    if verification not in {"verified", "valid", ""}:
        freshness = "unverified"
    if freshness != "fresh" or result_invalid:
        eligible = False

    window_start = reference.timestamp() - window_minutes * 60
    overlapping = bool(
        observed is not None
        and available is not None
        and observed.timestamp() <= window_start <= available.timestamp()
    )
    return {
        "eligible": eligible,
        "source": source_name,
        "entity": entity,
        "parser": parser,
        "freshness": freshness,
        "ageMinutes": age_minutes,
        "overlappingWindow": overlapping,
        "resultState": result_state,
        "resultCount": source.get("resultCount", 0),
    }


def assess_evidence_freshness(
    *, required: Iterable[Mapping[str, Any]] = (), optional: Iterable[Mapping[str, Any]] = (), now: Any = None
) -> dict[str, Any]:
    """Classify required and optional telemetry gaps without treating optional gaps as blockers."""
    reference = _now(now)
    invalid_states = {"skipped", "unknown", "late", "invalid", "future", "unverified", "stale", "missing"}
    blocking: list[Any] = []
    optional_gaps: list[Any] = []
    def gap(item: Mapping[str, Any]) -> bool:
        state = str(item.get("freshness", "")).lower()
        if state in invalid_states:
            return True
        # Required timestamps are source-specific and must be parseable and not
        # in the future, even when a caller supplied a misleading freshness flag.
        for field in ("observedAt", "availableAt"):
            if field not in item:
                return True
            parsed = _time(item.get(field))
            if parsed is None or parsed > reference:
                return True
        return False
    for item in required:
        if gap(item):
            blocking.append(item.get("source", item))
    for item in optional:
        if gap(item):
            optional_gaps.append(item.get("source", item))
    return {
        "state": "inconclusive" if blocking else "conclusive",
        "blockingGaps": blocking,
        "optionalGaps": optional_gaps,
        "optionalGapsBlockDecision": False,
    }


def resolve_source_precedence(observations: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Return precedence order and preserve conflicting values by observation kind."""
    items = [dict(item) for item in observations]
    rank = {name: index for index, name in enumerate(_PRECEDENCE)}
    indexed = list(enumerate(items))
    ordered = [item for _, item in sorted(indexed, key=lambda pair: (rank.get(str(pair[1].get("source")), len(rank)), pair[0]))]
    # Preserve the public source order while making identity selection
    # explicitly topology-first (identity authority is not caller-promotable).
    identity_items = [item for item in ordered if item.get("kind") == "identity"]
    if len(identity_items) > 1:
        identity_items.sort(key=lambda item: (0 if item.get("source") == "topology" else 1, rank.get(str(item.get("source")), len(rank))))
        iterator = iter(identity_items)
        ordered = [next(iterator) if item.get("kind") == "identity" else item for item in ordered]
    conflicts: list[dict[str, Any]] = []
    kinds: dict[Any, list[dict[str, Any]]] = {}
    for item in items:
        source = str(item.get("source", ""))
        # Kind-aware candidates: topology is authoritative for identity;
        # DBM/events are current health; LA signatures and historical feeds are
        # retained as independent evidence, never promoted by caller metadata.
        if source in {"dbm", "database-events", "events", "topology", "log-analytics"}:
            kinds.setdefault(item.get("kind"), []).append(item)
    for kind, group in kinds.items():
        values = {repr(item.get("value")) for item in group}
        if len(group) > 1 and len(values) > 1:
            conflicts.append({"kind": kind, "observations": group})
    return {"order": [str(item.get("source")) for item in ordered], "observations": ordered, "conflicts": conflicts}


def enforce_operational_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce minimum DBM polling, retention and stabilization safeguards."""
    minimums = {"dbmAlarmIntervalMinutes": 5, "dbmRetentionDays": 90, "stabilizationMinutes": 5}
    violations: list[str] = []
    for name, minimum in minimums.items():
        try:
            value = float(policy[name])
        except (KeyError, TypeError, ValueError):
            violations.append(name)
            continue
        if value < minimum:
            violations.append(name)
    return {"valid": not violations, "violations": violations, "policy": dict(policy)}


def deduplicate_events(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Deduplicate event identities and count each execution window once."""
    unique: list[dict[str, Any]] = []
    seen: set[str] = set()
    execution_windows: set[str] = set()
    late_events = 0
    def safe(value: Any) -> str:
        """Stable, hash-safe encoding for untrusted identity fields."""
        try:
            return repr(value)
        except Exception:
            return f"<{type(value).__name__}>"
    for event in events:
        item = dict(event)
        # Event ids are only unique inside a tenant; without that scope an
        # identical id from two tenants would incorrectly collapse.
        event_id = item.get("eventId")
        identity_parts = (
            item.get("tenant"),
            item.get("source"),
            item.get("resource"),
            item.get("window"),
            event_id if event_id is not None else "",
        )
        identity = "|".join(safe(part) for part in identity_parts)
        if identity in seen:
            continue
        seen.add(identity)
        unique.append(item)
        if item.get("late") is True:
            late_events += 1
        else:
            execution_windows.add("|".join(safe(item.get(part)) for part in ("tenant", "source", "resource", "window")))
    return {"uniqueEvents": len(unique), "executionCount": len(execution_windows), "lateEvents": late_events, "events": unique}
