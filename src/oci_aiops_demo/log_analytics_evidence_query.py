"""Local PRD02 request shape for a future Log Analytics evidence adapter.

This module deliberately creates no OCI client and executes no query.  It
provides the bounded, pointer-only request an authorized adapter may submit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .log_detection_event import LogDetectionEvent


_MAX_WINDOW_SECONDS = 60 * 60


def _timestamp(value: str, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return parsed


@dataclass(frozen=True)
class LogAnalyticsEvidenceQuery:
    entity_id: str
    entity_type: str
    source: str
    rule_id: str
    rule_version: str
    window_start: str
    window_end: str
    evidence_reference: str

    @classmethod
    def from_event(
        cls,
        event: LogDetectionEvent,
        *,
        start_at: str,
        end_at: str,
    ) -> "LogAnalyticsEvidenceQuery":
        start = _timestamp(start_at, "start_at")
        end = _timestamp(end_at, "end_at")
        elapsed = (end - start).total_seconds()
        if elapsed < 0 or elapsed > _MAX_WINDOW_SECONDS:
            raise ValueError("evidence query window must be between zero and one hour")
        if not event.evidence_reference.startswith("loganalytics://"):
            raise ValueError("evidenceReference must be a controlled Log Analytics reference")
        return cls(
            str(event.entity["id"]), str(event.entity["type"]), event.source,
            str(event.rule_or_query["id"]), str(event.rule_or_query["version"]),
            start.isoformat().replace("+00:00", "Z"), end.isoformat().replace("+00:00", "Z"),
            event.evidence_reference,
        )

    def to_dict(self) -> dict[str, str]:
        """Return adapter inputs without a raw message, signature, or secret."""
        return {
            "entityId": self.entity_id,
            "entityType": self.entity_type,
            "source": self.source,
            "ruleId": self.rule_id,
            "ruleVersion": self.rule_version,
            "windowStart": self.window_start,
            "windowEnd": self.window_end,
            "evidenceReference": self.evidence_reference,
        }
