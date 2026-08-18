from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import logging
import os
import sys
from pathlib import Path

from fdk import response


FUNCTION_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(FUNCTION_ROOT))

from oci_aiops_demo.orchestrator import AIOpsOrchestrator  # noqa: E402
from oci_aiops_demo.ingress import IngressValidationError, validate_event_payload  # noqa: E402
from oci_aiops_demo.state import LocalScopeProvider, ScopedWorkflowStore  # noqa: E402
from oci_aiops_demo.safety import redact_value  # noqa: E402


logger = logging.getLogger()
logger.setLevel(logging.INFO)

DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024
DEFAULT_MAX_BATCH_RECORDS = 100
WORKFLOW_STORE = ScopedWorkflowStore(
    max_entries=128,
    max_bytes=4 * 1024 * 1024,
    ttl_seconds=900,
)


def _local_scope_provider(event: dict, alarm):
    """Construct an explicitly local scope for dry-run fixtures only.

    Payload tenancy/producer fields are configuration inputs here, not claims
    of authenticated provenance. Production mode is rejected until a
    deployment adapter supplies trusted metadata and durable state.
    """
    tenant_id = os.getenv("OCI_AI_OPS_LOCAL_TENANT_ID", "").strip()
    compartment_id = os.getenv("OCI_AI_OPS_LOCAL_COMPARTMENT_ID", "").strip()
    producer = os.getenv("OCI_AI_OPS_LOCAL_PRODUCER", "").strip()
    if not tenant_id or not compartment_id or not producer:
        raise PermissionError("local trust scope is not configured")
    if alarm.compartment_id != compartment_id:
        raise PermissionError("alarm is outside the trusted local scope")
    return LocalScopeProvider(
        tenant_id=tenant_id,
        compartment_id=compartment_id,
        producer=producer,
    )(event, alarm)


def _response(ctx, body: dict, status_code: int = 200):
    # This is the final egress boundary, including error envelopes assembled
    # outside the workflow model layer.
    safe_body = redact_value(body)
    return response.Response(
        ctx,
        response_data=json.dumps(safe_body),
        headers={"Content-Type": "application/json"},
        status_code=status_code,
    )


def _max_payload_bytes() -> int:
    configured = os.getenv("OCI_AI_OPS_MAX_PAYLOAD_BYTES", str(DEFAULT_MAX_PAYLOAD_BYTES))
    try:
        value = int(configured)
    except ValueError:
        logger.warning("Invalid OCI_AI_OPS_MAX_PAYLOAD_BYTES; using the default limit")
        return DEFAULT_MAX_PAYLOAD_BYTES
    return max(1, min(value, 10 * DEFAULT_MAX_PAYLOAD_BYTES))


def _decode_stream_record(record: object) -> dict:
    if not isinstance(record, dict):
        raise ValueError("Connector Hub batch entries must be JSON objects")

    if "value" not in record:
        return record

    value = record["value"]
    if not isinstance(value, str):
        raise ValueError("Streaming record value must be a string")

    try:
        decoded = base64.b64decode(value, validate=True)
        event = json.loads(decoded)
    except (binascii.Error, json.JSONDecodeError, UnicodeDecodeError):
        try:
            event = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("Streaming record value is not a JSON event") from exc

    if not isinstance(event, dict):
        raise ValueError("Streaming record value must decode to a JSON object")
    return event


def _extract_events(body: object) -> tuple[list[dict], bool]:
    if isinstance(body, dict):
        return [body], False
    if isinstance(body, list) and body and all(isinstance(record, dict) for record in body):
        if len(body) > DEFAULT_MAX_BATCH_RECORDS:
            raise ValueError("Connector Hub batch exceeds the record limit")
        return body, True
    raise ValueError("Event payload must be an object or non-empty Connector Hub batch")


def _batch_result(result, *, replayed: bool, record_index: int) -> dict:
    return {
        "record_index": record_index,
        "status": "replayed" if replayed else "processed",
        "replayed": replayed,
        "incident_id": result.report.incident_id,
        "idempotency_key": result.alarm.idempotency_key,
        "classification": result.detection.classification,
        "action_type": result.plan.action_type,
        "execution_status": result.execution.status,
        "resolved": result.verification.resolved,
    }


def _poison_result(record: dict, *, record_index: int) -> dict:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return {
        "record_index": record_index,
        "status": "rejected",
        "reason": "invalid_stream_record",
        "poison_id": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24],
    }


def _production_adapters_available(*, durable_backend=None, scope_provider=None) -> bool:
    """Require an explicit production adapter before enabling mutations.

    This local demo does not ship OCI clients or an authenticated provenance
    verifier.  An operator must wire both through a deployment-specific
    adapter; configuration alone cannot turn the dry-run graph into production.
    """
    # No production adapter object is shipped in this repository. A config
    # flag must never enable a mutation-capable path.  An explicit adapter
    # injection seam is available to deployment tests, but it requires both
    # the complete conditional port and an authenticated scope provider.
    if durable_backend is None or scope_provider is None:
        return False
    required = ("conditional_reserve", "conditional_get", "conditional_renew", "conditional_put", "conditional_release")
    if any(not callable(getattr(durable_backend, name, None)) for name in required):
        return False
    return bool(getattr(scope_provider, "authenticated", False))


def _trusted_local_now():
    value = os.getenv("OCI_AI_OPS_TRUSTED_NOW", "").strip()
    if not value:
        raise IngressValidationError("local trusted clock is required")
    from datetime import datetime, timezone
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IngressValidationError("local trusted clock is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IngressValidationError("local trusted clock must include a timezone")
    return parsed.astimezone(timezone.utc)


def _local_provenance_verifier(event: dict) -> bool:
    provenance = event.get("provenance")
    return isinstance(provenance, dict) and provenance.get("source") == "local-fixture"


def handler(ctx, data: io.BytesIO | None = None):
    raw = (data or io.BytesIO(b"{}")).getvalue() or b"{}"
    if len(raw) > _max_payload_bytes():
        logger.warning("Rejected oversized OCI AIOps event payload (%d bytes)", len(raw))
        return _response(
            ctx,
            {"status": "error", "message": "Event payload exceeds the configured size limit."},
            status_code=413,
        )

    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        logger.warning("Rejected malformed OCI AIOps event payload")
        return _response(
            ctx,
            {"status": "error", "message": "Invalid event payload."},
            status_code=400,
        )

    try:
        events, is_batch = _extract_events(body)
    except ValueError:
        logger.warning("Rejected invalid OCI AIOps event or Connector Hub batch")
        return _response(
            ctx,
            {"status": "error", "message": "Invalid event payload."},
            status_code=400,
        )

    try:
        dry_run = os.getenv("OCI_AI_OPS_DRY_RUN", "true").lower() not in {"0", "false", "no"}
        allowed_compartment_id = os.getenv("OCI_AI_OPS_LOCAL_COMPARTMENT_ID", "").strip()
        if not dry_run:
            return _response(
                ctx,
                {
                    "status": "error",
                    "message": "Production adapters and provenance verifier are not configured.",
                },
                status_code=503,
            )
        if os.getenv("OCI_AI_OPS_TRUST_MODE", "").strip().lower() != "local-only":
            return _response(ctx, {"status": "error", "message": "Explicit local-only trust mode is required."}, status_code=503)
        if not allowed_compartment_id or not os.getenv("OCI_AI_OPS_LOCAL_TENANT_ID", "").strip() or not os.getenv("OCI_AI_OPS_LOCAL_PRODUCER", "").strip():
            return _response(ctx, {"status": "error", "message": "Local trust scope is not configured."}, status_code=503)
        trusted_now = _trusted_local_now()
        orchestrator = AIOpsOrchestrator(
            dry_run=dry_run,
            store=WORKFLOW_STORE,
            scope_provider=_local_scope_provider,
        )
        if is_batch:
            batch_results: list[dict] = []
            processed = 0
            rejected = 0
            for record_index, record in enumerate(events):
                try:
                    event = _decode_stream_record(record)
                    validate_event_payload(
                        event,
                        allowed_compartment_id=allowed_compartment_id,
                        trusted_now=trusted_now,
                        max_age_seconds=30 * 24 * 60 * 60,
                        provenance_verifier=_local_provenance_verifier,
                        require_provenance=True,
                    )
                except (ValueError, IngressValidationError):
                    rejected += 1
                    batch_results.append(_poison_result(record, record_index=record_index))
                    continue

                result, replayed = orchestrator.run_with_status(event)
                processed += 1
                batch_results.append(
                    _batch_result(
                        result,
                        replayed=replayed,
                        record_index=record_index,
                    )
                )
            response_body = {
                "processed": processed,
                "rejected": rejected,
                "results": batch_results,
            }
        else:
            event = events[0]
            validate_event_payload(
                event,
                allowed_compartment_id=allowed_compartment_id,
                trusted_now=trusted_now,
                max_age_seconds=30 * 24 * 60 * 60,
                provenance_verifier=_local_provenance_verifier,
                require_provenance=True,
            )
            result, replayed = orchestrator.run_with_status(event)
            response_body = result.to_dict(include_raw=False)
            response_body["replayed"] = replayed
            processed = 1
        logger.info("OCI AIOps workflow completed for %d event(s)", processed)
        return _response(ctx, response_body)
    except IngressValidationError:
        logger.warning("Rejected untrusted or malformed OCI AIOps event")
        return _response(
            ctx,
            {"status": "error", "message": "Invalid event payload."},
            status_code=400,
        )
    except Exception:
        # Do not format an exception: provider payloads frequently appear in
        # parser/adapter exception strings.  The fixed digest supports local
        # correlation without exposing input or stack data.
        logger.error("OCI AIOps workflow failed [code=workflow_error correlation=%s]",
                     hashlib.sha256(b"workflow_error").hexdigest()[:12])
        return _response(
            ctx,
            {"status": "error", "message": "Internal workflow error."},
            status_code=500,
        )
