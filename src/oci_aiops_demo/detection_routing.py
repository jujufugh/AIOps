"""Local PRD02 routing simulation; it performs no OCI network operations."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from typing import Any, Mapping

from .log_detection_event import LogDetectionEvent


@dataclass(frozen=True)
class RoutingResult:
    metric_emitted: bool
    alarm_created: bool
    journal_state: str
    notification_state: str


@dataclass(frozen=True)
class CriticalDetectionTarget:
    met: bool
    elapsed_seconds: float
    rule_id: str
    rule_version: str
    entity_id: str
    evidence_reference: str


def _timestamp(value: str, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return parsed


def critical_detection_target(event: LogDetectionEvent, alarm_created_at: str) -> CriticalDetectionTarget:
    """Measure the PRD02 critical target from Log Analytics ingest time.

    The result is an auditable local SLO calculation; it does not claim that a
    real OCI alarm was created.
    """
    if event.dimensions.get("severity") != "critical":
        raise ValueError("critical detection target requires severity=critical")
    elapsed = (_timestamp(alarm_created_at, "alarm_created_at") - _timestamp(event.ingest_time, "ingestTime")).total_seconds()
    if elapsed < 0:
        raise ValueError("alarm_created_at cannot precede ingestTime")
    return CriticalDetectionTarget(
        elapsed <= 300, elapsed, str(event.rule_or_query["id"]),
        str(event.rule_or_query["version"]), str(event.entity["id"]), event.evidence_reference,
    )


class DetectionRouter:
    def __init__(self) -> None:
        self.journal: list[dict[str, str]] = []
        self._keys: set[str] = set()

    def route(
        self,
        event: LogDetectionEvent,
        *,
        dependencies: Mapping[str, Any] | None = None,
    ) -> RoutingResult:
        """Route a normalized event through the local durable-fanout model.

        Dependencies model explicitly injected fault states for tests; this
        method performs no live Monitoring, Streaming, or Notifications call.
        A failed journal attempt deliberately does not consume the idempotency
        key so a later retry can create one logical durable event.
        """
        availability = {
            "monitoringAvailable": True,
            "streamingAvailable": True,
            "notificationsAvailable": True,
        }
        if dependencies is not None:
            for key, value in dependencies.items():
                if key not in availability:
                    raise ValueError(f"unsupported routing dependency: {key}")
                if not isinstance(value, bool):
                    raise ValueError(f"{key} must be boolean")
                availability[key] = value
        if not availability["monitoringAvailable"]:
            return RoutingResult(False, False, "not_routed", "not_queued")
        # `evidenceReference` is the controlled, bounded query/window pointer;
        # eventTime alone is a signal timestamp and not a safe window identity.
        material = "|".join((event.rule_or_query["id"], event.rule_or_query["version"], event.entity["id"], event.signature, event.evidence_reference))
        key = hashlib.sha256(material.encode()).hexdigest()
        if key in self._keys:
            return RoutingResult(True, True, "duplicate", "already_queued")
        if not availability["streamingAvailable"]:
            return RoutingResult(True, True, "retry_pending", "degraded" if not availability["notificationsAvailable"] else "queued")
        self._keys.add(key)
        self.journal.append({"idempotencyKey": key, "evidenceReference": event.evidence_reference, "ruleId": str(event.rule_or_query["id"])})
        return RoutingResult(True, True, "recorded", "degraded" if not availability["notificationsAvailable"] else "queued")
