"""RED contracts for PRD-C01 ingress trust, freshness, and redaction boundaries."""

from __future__ import annotations

import io
import importlib.util
import json
import os
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from oci_aiops_demo.ingress import IngressValidationError, validate_event_payload
from oci_aiops_demo.models import AlarmPayload
from oci_aiops_demo.orchestrator import AIOpsOrchestrator
from oci_aiops_demo.state import LocalScopeProvider, ScopedWorkflowStore


ROOT = Path(__file__).resolve().parents[1]
TRUSTED_NOW = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
SECRET = "Bearer super-secret-token password=correct-horse"
LOCAL_TENANT = "ocid1.tenancy.oc1..local-fixture"
LOCAL_COMPARTMENT = "ocid1.compartment.oc1..demo"
LOCAL_PRODUCER = "local.fixture.monitoring"


class _FakeResponse:
    def __init__(self, _ctx, *, response_data: str, headers=None, status_code: int = 200):
        self.response_data = response_data
        self.headers = headers or {}
        self.status_code = status_code


def _load_function():
    fdk = types.ModuleType("fdk")
    fdk.response = types.SimpleNamespace(Response=_FakeResponse)
    sys.modules["fdk"] = fdk
    path = ROOT / "functions/aiops-agent/func.py"
    spec = importlib.util.spec_from_file_location("aiops_ingress_function", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _alarm(**changes):
    payload = json.loads((ROOT / "samples/alarms/compute_cpu_high.json").read_text())
    payload.update(changes)
    return payload


def _database_event(**changes):
    payload = {
        "eventType": "com.oraclecloud.databaseservice.databaseaction.begin",
        "eventID": "event-c01-1",
        "eventTime": "2026-07-30T11:59:00Z",
        "data": {
            "resourceId": "ocid1.database.oc1.iad.demo",
            "compartmentId": "ocid1.compartment.oc1..demo",
            "additionalDetails": {"eventName": "DATABASE_ACTION"},
        },
    }
    payload.update(changes)
    return payload


def _validate_at_boundary(payload, **kwargs):
    """Call the proposed injected-clock boundary without masking missing API as an error."""
    try:
        return validate_event_payload(payload, **kwargs)
    except TypeError as exc:
        raise AssertionError(
            "validate_event_payload must expose an injected trusted clock/provenance boundary"
        ) from exc


def _scoped_orchestrator() -> AIOpsOrchestrator:
    return AIOpsOrchestrator(
        store=ScopedWorkflowStore(),
        scope_provider=LocalScopeProvider(
            tenant_id=LOCAL_TENANT,
            compartment_id=LOCAL_COMPARTMENT,
            producer=LOCAL_PRODUCER,
        ),
    )


class IngressTrustBoundaryREDTests(unittest.TestCase):
    def test_credential_shaped_text_is_redacted_across_all_default_outputs(self):
        payload = _alarm(title=f"CPU alert: {SECRET}", message=f"Healthy context: {SECRET}", body=SECRET)
        alarm = AlarmPayload.from_dict(payload)
        serializer = getattr(alarm, "to_dict", None)
        self.assertTrue(callable(serializer), "AlarmPayload must expose a redacted default serializer")
        self.assertNotIn(SECRET, json.dumps(serializer(), default=str))

        result = _scoped_orchestrator().run(payload)
        encoded = json.dumps(result.to_dict())
        self.assertNotIn(SECRET, encoded)
        self.assertIn("CPU alert", encoded)

        for ordinary_key in ("title", "message", "body"):
            candidate = _alarm(**{ordinary_key: f"benign text {SECRET}"})
            self.assertNotIn(SECRET, json.dumps(AIOpsOrchestrator().run(candidate).to_dict()))

        store = ScopedWorkflowStore()
        orchestrator = AIOpsOrchestrator(
            store=store,
            scope_provider=LocalScopeProvider(
                tenant_id=LOCAL_TENANT,
                compartment_id=LOCAL_COMPARTMENT,
                producer=LOCAL_PRODUCER,
            ),
        )
        orchestrated = orchestrator.run(payload)
        scope = orchestrator._scope_for(payload, orchestrated.alarm)
        replay = store.get(scope)
        self.assertIsNotNone(replay)
        self.assertNotIn(SECRET, json.dumps(replay.to_dict()))

    def test_credential_patterns_are_removed_before_classification_and_signal_text(self):
        patterns = (
            "Authorization: Bearer abc.def.ghi",
            "password=correct-horse",
            "x-api-key=ak_test_123456",
            "https://user:pass@example.invalid/private",
            "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
        )
        for index, credential in enumerate(patterns):
            with self.subTest(credential=credential):
                payload = _alarm(
                    title=f"CPU alert {index} (benign context)",
                    message=f"benign operator note {index}",
                    dimensions={"resourceId": "ocid1.instance.oc1..demo", "nested": {"detail": credential}},
                    data={"additionalDetails": {"operator_note": credential}},
                )
                alarm = AlarmPayload.from_dict(payload)
                self.assertNotIn(credential, alarm.title)
                self.assertNotIn(credential, alarm.message)
                self.assertNotIn(credential, json.dumps(alarm.raw, default=str))
                self.assertNotIn(credential, alarm.signal_text())
                self.assertIn("benign", alarm.signal_text())

    def test_function_response_redacts_secret_text_but_keeps_benign_text(self):
        function = _load_function()
        payload = _alarm(
            title=f"CPU alert: {SECRET}",
            message="benign operator context",
            provenance={"source": "local-fixture"},
        )
        with patch.dict(
            os.environ,
            {
                "OCI_AI_OPS_DRY_RUN": "true",
                "OCI_AI_OPS_TRUST_MODE": "local-only",
                "OCI_AI_OPS_TRUSTED_NOW": TRUSTED_NOW.isoformat(),
                "OCI_AI_OPS_LOCAL_TENANT_ID": LOCAL_TENANT,
                "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": LOCAL_COMPARTMENT,
                "OCI_AI_OPS_LOCAL_PRODUCER": LOCAL_PRODUCER,
            },
            clear=False,
        ):
            response = function.handler(object(), io.BytesIO(json.dumps(payload).encode()))
        self.assertEqual(response.status_code, 200)
        body = json.loads(response.response_data)
        self.assertNotIn(SECRET, response.response_data)
        self.assertIn("CPU alert", response.response_data)
        self.assertIn("benign", response.response_data)

    def test_stale_future_timezone_less_and_event_ingest_invalid_are_rejected(self):
        cases = (
            _alarm(timestamp="2026-07-29T00:00:00Z"),
            _alarm(timestamp="2026-07-30T12:10:00Z"),
            _alarm(timestamp="2026-07-30T11:59:00"),
            _database_event(eventTime="2026-07-30T11:59:00Z", ingestTime="2026-07-30T11:58:00Z"),
            _database_event(eventTime="2026-07-30T11:59:00Z", ingestTime="2026-07-30T12:01:00Z"),
        )
        for payload in cases:
            with self.subTest(payload=payload):
                with self.assertRaises(IngressValidationError):
                    _validate_at_boundary(payload, trusted_now=TRUSTED_NOW)

    def test_missing_compartment_is_rejected_not_fabricated_from_configuration(self):
        payload = _alarm()
        payload.pop("compartmentId")
        with self.assertRaises(IngressValidationError):
            validate_event_payload(payload, allowed_compartment_id="ocid1.compartment.oc1..trusted")

        function = _load_function()
        with patch.dict(os.environ, {"OCI_AI_OPS_ALLOWED_COMPARTMENT_ID": "ocid1.compartment.oc1..trusted"}, clear=False):
            response = function.handler(object(), io.BytesIO(json.dumps(payload).encode()))
        self.assertNotEqual(response.status_code, 200)

    def test_unknown_or_spoofed_provenance_fails_closed(self):
        payload = _alarm(provenance={"source": "spoofed-partner", "signature": "forged"})
        with self.assertRaises(IngressValidationError):
            _validate_at_boundary(payload, provenance_verifier=lambda _: False)

    def test_require_provenance_without_verifier_fails_closed(self):
        with self.assertRaises(IngressValidationError):
            _validate_at_boundary(_alarm(), require_provenance=True)

    def test_explicit_local_only_provenance_verifier_allows_deterministic_fixture(self):
        payload = _alarm(provenance={"source": "local-fixture", "fixture_id": "c01"})
        _validate_at_boundary(
            payload,
            provenance_verifier=lambda event: event.get("provenance", {}).get("source") == "local-fixture",
        )

    def test_non_dry_function_mode_fails_closed_without_production_adapters(self):
        function = _load_function()
        with patch.dict(
            os.environ,
            {"OCI_AI_OPS_DRY_RUN": "false", "OCI_AI_OPS_PRODUCTION_ADAPTER": "configured"},
            clear=False,
        ):
            response = function.handler(object(), io.BytesIO(json.dumps(_alarm()).encode()))
        self.assertEqual(response.status_code, 503)
        self.assertIn("production adapter", response.response_data.lower())

    def test_dry_run_requires_explicit_local_trust_mode_and_injected_clock(self):
        function = _load_function()
        raw = io.BytesIO(json.dumps(_alarm()).encode())
        with patch.dict(
            os.environ,
            {"OCI_AI_OPS_DRY_RUN": "true", "OCI_AI_OPS_TRUST_MODE": "", "OCI_AI_OPS_TRUSTED_NOW": ""},
            clear=False,
        ):
            rejected = function.handler(object(), raw)
        self.assertNotEqual(rejected.status_code, 200)

        with patch.dict(
            os.environ,
            {
                "OCI_AI_OPS_DRY_RUN": "true",
                "OCI_AI_OPS_TRUST_MODE": "local-only",
                "OCI_AI_OPS_TRUSTED_NOW": TRUSTED_NOW.isoformat(),
                "OCI_AI_OPS_LOCAL_TENANT_ID": LOCAL_TENANT,
                "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": LOCAL_COMPARTMENT,
                "OCI_AI_OPS_LOCAL_PRODUCER": LOCAL_PRODUCER,
            },
            clear=False,
        ):
            accepted = function.handler(object(), io.BytesIO(json.dumps(_alarm(
                timestamp="2026-07-30T11:59:00Z",
                provenance={"source": "local-fixture"},
            )).encode()))
        self.assertEqual(accepted.status_code, 200)


if __name__ == "__main__":
    unittest.main()
