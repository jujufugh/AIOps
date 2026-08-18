"""Pointer-only local PRD02 collection-health metadata and detector inputs."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping

from .safety import validate_controlled_reference


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _timestamp(value: Any, field: str) -> datetime:
    text = _text(value, field)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return parsed


def _whole_nonnegative(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be boolean")
    return value


@dataclass(frozen=True)
class CollectionHealthSnapshot:
    deployment: str
    source_family: str
    source: str
    entity_id: str
    expected_freshness_seconds: int
    latest_observed_event_at: str
    latest_successful_upload_at: str
    upload_data_size: int
    upload_failure_count: int
    scheduled_task_succeeded: bool
    parser_healthy: bool
    evidence_ref: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CollectionHealthSnapshot":
        if (
            "sourceId" in data
            and "source" in data
            and data["sourceId"] != data["source"]
        ):
            raise ValueError("inconsistent aliases: sourceId/source")
        freshness = _whole_nonnegative(data.get("expectedFreshnessSeconds"), "expectedFreshnessSeconds")
        if freshness <= 0:
            raise ValueError("expectedFreshnessSeconds must be positive")
        observed = _timestamp(data.get("latestObservedEventAt"), "latestObservedEventAt")
        upload = _timestamp(data.get("latestSuccessfulUploadAt"), "latestSuccessfulUploadAt")
        if "evidenceRef" in data and "evidence_ref" in data and data["evidenceRef"] != data["evidence_ref"]:
            raise ValueError("inconsistent aliases: evidenceRef/evidence_ref")
        evidence_ref = data.get("evidenceRef", data.get("evidence_ref"))
        if not validate_controlled_reference(evidence_ref, strict=True):
            raise ValueError("evidenceRef must be an immutable evidence reference")
        return cls(
            _text(data.get("deployment"), "deployment"),
            _text(data.get("sourceFamily"), "sourceFamily"),
            _text(data.get("sourceId", data.get("source")), "sourceId"),
            _text(data.get("entityId"), "entityId"),
            freshness,
            observed.isoformat().replace("+00:00", "Z"),
            upload.isoformat().replace("+00:00", "Z"),
            _whole_nonnegative(data.get("logCollectionUploadDataSize"), "logCollectionUploadDataSize"),
            _whole_nonnegative(data.get("logCollectionUploadFailureCount"), "logCollectionUploadFailureCount"),
            _boolean(data.get("scheduledTaskSucceeded"), "scheduledTaskSucceeded"),
            _boolean(data.get("parserHealthy"), "parserHealthy"),
            evidence_ref,
        )

    def state_at(self, observed_at: str) -> str:
        now = _timestamp(observed_at, "observed_at")
        latest_event = _timestamp(self.latest_observed_event_at, "latestObservedEventAt")
        latest_upload = _timestamp(self.latest_successful_upload_at, "latestSuccessfulUploadAt")
        if latest_event > now or latest_upload > now:
            return "invalid_timestamp"
        limit = timedelta(seconds=self.expected_freshness_seconds)
        if now - latest_event > limit or now - latest_upload > limit:
            return "stale"
        if not self.scheduled_task_succeeded:
            return "scheduled_task_failed"
        if not self.parser_healthy:
            return "parser_drift"
        if self.upload_failure_count:
            return "collection_degraded"
        return "fresh"

    def detector_health(self, observed_at: str, *, required: bool) -> dict[str, Any]:
        state = self.state_at(observed_at)
        return {
            "requiredCollectionFresh": state == "fresh" if required else True,
            "scheduledTaskSucceeded": self.scheduled_task_succeeded if required else True,
            "parserHealthy": self.parser_healthy if required else True,
            "optionalSourceState": state if not required else None,
            "collectionHealthRef": self.evidence_ref,
        }

    def dashboard_row(self, observed_at: str) -> dict[str, Any]:
        return {
            "deployment": self.deployment,
            "sourceFamily": self.source_family,
            "source": self.source,
            "entityId": self.entity_id,
            "collectionState": self.state_at(observed_at),
            "logCollectionUploadDataSize": self.upload_data_size,
            "logCollectionUploadFailureCount": self.upload_failure_count,
            "scheduledTaskStatus": "succeeded" if self.scheduled_task_succeeded else "failed",
            "parserHealth": "healthy" if self.parser_healthy else "drift",
            "collectionHealthRef": self.evidence_ref,
        }
