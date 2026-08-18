from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable


class IngressValidationError(ValueError):
    pass


ALARM_TRANSITIONS = {
    "FIRING",
    "FIRING_TO_OK",
    "OK",
    "OK_TO_FIRING",
    "RESET",
    "RESET_TO_FIRING",
}


def _metadata(payload: dict) -> dict:
    value = payload.get("alarmMetaData") or payload.get("alarm_metadata") or {}
    if isinstance(value, list):
        return next((item for item in value if isinstance(item, dict)), {})
    return value if isinstance(value, dict) else {}


def _dimensions(payload: dict, metadata: dict) -> dict:
    value: Any = payload.get("dimensions") or metadata.get("dimensions") or {}
    if isinstance(value, list):
        return next((item for item in value if isinstance(item, dict)), {})
    return value if isinstance(value, dict) else {}


def _require_text(value: Any, field: str, *, max_length: int = 8192) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IngressValidationError(f"{field} is required")
    if len(value) > max_length:
        raise IngressValidationError(f"{field} exceeds the maximum length")
    return value


def _parse_timestamp(value: Any, field: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise IngressValidationError(f"{field} must be an RFC3339 string")
    # A trailing Z is the only accepted UTC shorthand; reject timezone-less
    # values rather than silently interpreting them in the host timezone.
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IngressValidationError(f"{field} must be an RFC3339 string") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IngressValidationError(f"{field} must include an RFC3339 timezone")
    return parsed.astimezone(timezone.utc)


def _validate_timestamp(value: Any) -> None:
    if value in (None, ""):
        return
    if not isinstance(value, str):
        raise IngressValidationError("timestamp must be an RFC3339 string")
    _parse_timestamp(value)


def validate_event_payload(
    payload: dict,
    *,
    allowed_compartment_id: str = "",
    trusted_now: datetime | None = None,
    max_age_seconds: int = 24 * 60 * 60,
    future_skew_seconds: int = 300,
    provenance_verifier: Callable[[dict], bool] | None = None,
    require_provenance: bool = False,
) -> None:
    """Validate supported OCI Monitoring and Database Service event shapes.

    ``trusted_now`` and ``provenance_verifier`` are explicit trust-boundary
    seams.  Production callers must inject a verifier owned by the invocation
    adapter; local deterministic fixtures may provide a narrowly scoped
    verifier.  The default path remains shape validation for compatibility.
    """

    if not isinstance(payload, dict) or not payload:
        raise IngressValidationError("event must be a non-empty JSON object")

    if require_provenance and provenance_verifier is None:
        raise IngressValidationError("event provenance verifier is required")
    if provenance_verifier is not None:
        try:
            verified = provenance_verifier(payload)
        except Exception as exc:  # verifier failures fail closed
            raise IngressValidationError("event provenance could not be verified") from exc
        if verified is not True:
            raise IngressValidationError("event provenance could not be verified")

    if trusted_now is not None:
        if trusted_now.tzinfo is None or trusted_now.utcoffset() is None:
            raise IngressValidationError("trusted clock must include an RFC3339 timezone")
        trusted_now = trusted_now.astimezone(timezone.utc)
        if max_age_seconds < 0 or future_skew_seconds < 0:
            raise ValueError("freshness bounds must be non-negative")

    event_type = str(payload.get("eventType") or payload.get("event_type") or "")
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    details = data.get("additionalDetails") or data.get("additional_details") or {}
    if not isinstance(details, dict):
        details = {}
    metadata_value = payload.get("alarmMetaData") or payload.get("alarm_metadata")
    if isinstance(metadata_value, list) and (
        len(metadata_value) != 1 or not isinstance(metadata_value[0], dict)
    ):
        raise IngressValidationError("alarmMetaData must contain exactly one object")
    metadata = _metadata(payload)
    dimensions = _dimensions(payload, metadata)

    if event_type.startswith("com.oraclecloud.databaseservice."):
        _require_text(payload.get("eventID") or payload.get("eventId"), "eventID", max_length=256)
        _require_text(details.get("eventName") or details.get("event_name"), "eventName", max_length=256)
        resource_id = _require_text(
            data.get("resourceId") or data.get("resource_id"),
            "data.resourceId",
            max_length=512,
        )
        compartment_id = _require_text(
            data.get("compartmentId") or data.get("compartment_id"),
            "data.compartmentId",
            max_length=512,
        )
        event_time = _require_text(payload.get("eventTime"), "eventTime", max_length=64)
        event_at = _parse_timestamp(event_time, "eventTime")
        ingest_raw = payload.get("ingestTime") or payload.get("ingest_time")
        ingest_at = _parse_timestamp(ingest_raw, "ingestTime") if ingest_raw not in (None, "") else None
        if ingest_at is not None and event_at > ingest_at:
            raise IngressValidationError("eventTime cannot be after ingestTime")
    else:
        transition = str(payload.get("type") or payload.get("alarmType") or "").upper()
        if transition not in ALARM_TRANSITIONS:
            raise IngressValidationError("unsupported alarm transition or event type")
        _require_text(payload.get("title") or payload.get("displayName"), "title", max_length=512)
        _require_text(payload.get("severity") or metadata.get("severity"), "severity", max_length=32)
        _require_text(
            payload.get("id")
            or payload.get("alarmId")
            or payload.get("dedupeKey")
            or metadata.get("id"),
            "alarm identifier",
            max_length=512,
        )
        metadata_dimensions = metadata.get("dimensions") or []
        if isinstance(metadata_dimensions, list) and len(metadata_dimensions) > 1:
            raise IngressValidationError(
                "grouped alarm dimensions are ambiguous; enable split-per-metric notifications"
            )
        resource_id = _require_text(
            payload.get("resourceId")
            or dimensions.get("resourceId")
            or dimensions.get("resource_id"),
            "resourceId",
            max_length=512,
        )
        compartment_id = _require_text(
            payload.get("compartmentId")
            or payload.get("compartment_id")
            or metadata.get("compartmentId"),
            "compartmentId",
            max_length=512,
        )
        timestamp = _require_text(payload.get("timestamp"), "timestamp", max_length=64)
        event_at = _parse_timestamp(timestamp, "timestamp")

    ingest_raw = payload.get("ingestTime") or payload.get("ingest_time")
    ingest_at = _parse_timestamp(ingest_raw, "ingestTime") if ingest_raw not in (None, "") else None
    if ingest_at is not None and event_at > ingest_at:
        raise IngressValidationError("event timestamp cannot be after ingest time")

    if trusted_now is not None:
        if event_at > trusted_now + timedelta(seconds=future_skew_seconds):
            raise IngressValidationError("event timestamp is in the future")
        if trusted_now - event_at > timedelta(seconds=max_age_seconds):
            raise IngressValidationError("event timestamp is stale")
        if ingest_at is not None:
            if ingest_at > trusted_now:
                raise IngressValidationError("ingest timestamp is in the future")
            if trusted_now - ingest_at > timedelta(seconds=max_age_seconds):
                raise IngressValidationError("ingest timestamp is stale")

    if not resource_id.startswith("ocid1."):
        raise IngressValidationError("resourceId must be an OCI OCID")
    if allowed_compartment_id and compartment_id != allowed_compartment_id:
        raise IngressValidationError("event is outside the configured compartment scope")

    message = payload.get("message") or payload.get("body") or details.get("message") or ""
    if not isinstance(message, str) or len(message) > 8192:
        raise IngressValidationError("message exceeds the maximum length")
