from __future__ import annotations

import base64
import binascii
import importlib.util
import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
LOCAL_TENANT = "ocid1.tenancy.oc1..local-fixture"
LOCAL_COMPARTMENT = "ocid1.compartment.oc1..demo"
LOCAL_PRODUCER = "local.fixture.monitoring"


class FakeFdkResponse:
    def __init__(
        self,
        _ctx,
        *,
        response_data: str,
        headers: dict | None = None,
        status_code: int = 200,
    ) -> None:
        self.response_data = response_data
        self.headers = headers or {}
        self.status_code = status_code


def load_function_module():
    fdk_module = types.ModuleType("fdk")
    fdk_module.response = types.SimpleNamespace(Response=FakeFdkResponse)
    sys.modules["fdk"] = fdk_module

    function_path = ROOT / "functions/aiops-agent/func.py"
    spec = importlib.util.spec_from_file_location("aiops_function_under_test", function_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load OCI Function handler")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FunctionHandlerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.function = load_function_module()

    def invoke(self, raw: bytes) -> FakeFdkResponse:
        raw = self._with_fixture_provenance(raw)
        local_scope = {
            "OCI_AI_OPS_LOCAL_TENANT_ID": self.function.os.environ.get(
                "OCI_AI_OPS_LOCAL_TENANT_ID", LOCAL_TENANT
            ),
            "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": self.function.os.environ.get(
                "OCI_AI_OPS_LOCAL_COMPARTMENT_ID", LOCAL_COMPARTMENT
            ),
            "OCI_AI_OPS_LOCAL_PRODUCER": self.function.os.environ.get(
                "OCI_AI_OPS_LOCAL_PRODUCER", LOCAL_PRODUCER
            ),
        }
        with patch.dict(
            self.function.os.environ,
            {
                "OCI_AI_OPS_DRY_RUN": "true",
                "OCI_AI_OPS_TRUST_MODE": "local-only",
                "OCI_AI_OPS_TRUSTED_NOW": "2026-07-30T12:00:00Z",
                **local_scope,
            },
            clear=False,
        ):
            return self.function.handler(object(), io.BytesIO(raw))

    @staticmethod
    def _with_fixture_provenance(raw: bytes) -> bytes:
        """Add the explicit local fixture provenance required by the handler.

        Invalid JSON and deliberately malformed stream values stay untouched so
        the negative ingress paths remain genuine negative tests.
        """
        try:
            body = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return raw

        def trusted_event(event: object) -> object:
            if isinstance(event, dict):
                event = dict(event)
                event.setdefault("provenance", {"source": "local-fixture"})
            return event

        if isinstance(body, dict):
            return json.dumps(trusted_event(body)).encode("utf-8")
        if not isinstance(body, list):
            return raw
        decorated = []
        for record in body:
            if not isinstance(record, dict) or not isinstance(record.get("value"), str):
                decorated.append(record)
                continue
            try:
                decoded = base64.b64decode(record["value"], validate=True)
                event = json.loads(decoded)
            except (binascii.Error, ValueError, UnicodeDecodeError, json.JSONDecodeError):
                decorated.append(record)
                continue
            if not isinstance(event, dict):
                decorated.append(record)
                continue
            decorated_record = dict(record)
            decorated_record["value"] = base64.b64encode(
                json.dumps(trusted_event(event)).encode("utf-8")
            ).decode("ascii")
            decorated.append(decorated_record)
        return json.dumps(decorated).encode("utf-8")

    def test_valid_database_event_does_not_echo_raw_payload(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/database_archiver_hang.json").read_text(encoding="utf-8")
        )

        result = self.invoke(json.dumps(payload).encode("utf-8"))
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 200)
        self.assertEqual(body["detection"]["classification"], "database_archiver_hang")
        self.assertNotIn("raw", body["alarm"])

    def test_invalid_json_returns_bounded_client_error(self) -> None:
        result = self.invoke(b"{not-json")
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 400)
        self.assertEqual(body, {"status": "error", "message": "Invalid event payload."})

    def test_invalid_batch_payload_is_rejected(self) -> None:
        result = self.invoke(b"[1]")

        self.assertEqual(result.status_code, 400)

    def test_connector_hub_stream_batch_is_processed(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/database_archiver_hang.json").read_text(encoding="utf-8")
        )
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        batch = [
            {
                "key": None,
                "value": encoded,
                "partition": "0",
                "offset": 42,
                "timestamp": 1783692000000,
            }
        ]

        result = self.invoke(json.dumps(batch).encode("utf-8"))
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 200)
        self.assertEqual(body["processed"], 1)
        self.assertEqual(body["results"][0]["classification"], "database_archiver_hang")
        self.assertNotIn("raw", body["results"][0])

    def test_malformed_connector_hub_record_is_rejected(self) -> None:
        batch = [{"value": "not-valid-base64-or-json"}]

        result = self.invoke(json.dumps(batch).encode("utf-8"))
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 200)
        self.assertEqual(body["processed"], 0)
        self.assertEqual(body["rejected"], 1)

    def test_mixed_connector_hub_batch_isolates_poison_record(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/compute_memory_high.json").read_text(encoding="utf-8")
        )
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        batch = [{"value": "poison"}, {"value": encoded}]

        result = self.invoke(json.dumps(batch).encode("utf-8"))
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 200)
        self.assertEqual(body["processed"], 1)
        self.assertEqual(body["rejected"], 1)
        self.assertEqual(body["results"][1]["classification"], "memory_pressure")

    def test_replayed_stream_record_returns_prior_result(self) -> None:
        payload = json.loads(
            (ROOT / "samples/alarms/database_ora_00600.json").read_text(encoding="utf-8")
        )
        payload["id"] = "function-replay-alarm"
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        batch = [{"value": encoded}]

        first = json.loads(self.invoke(json.dumps(batch).encode("utf-8")).response_data)
        second = json.loads(self.invoke(json.dumps(batch).encode("utf-8")).response_data)

        self.assertFalse(first["results"][0]["replayed"])
        self.assertTrue(second["results"][0]["replayed"])
        self.assertEqual(first["results"][0]["incident_id"], second["results"][0]["incident_id"])

    def test_real_oci_raw_alarm_shape_is_normalized(self) -> None:
        payload = {
            "dedupeKey": "raw-alarm-stream-1",
            "title": "Host pressure",
            "body": "CPU threshold breached",
            "type": "OK_TO_FIRING",
            "severity": "CRITICAL",
            "timestamp": "2026-07-10T18:00:00Z",
            "compartmentId": "ocid1.compartment.oc1..demo",
            "alarmMetaData": [
                {
                    "id": "ocid1.alarm.oc1.iad.demo",
                    "status": "FIRING",
                    "severity": "CRITICAL",
                    "namespace": "oci_computeagent",
                    "query": "CpuUtilization[1m].mean() > 85",
                    "dimensions": [
                        {
                            "resourceId": "ocid1.instance.oc1.iad.demo",
                            "resourceDisplayName": "aiops-demo-host",
                        }
                    ],
                    "metricValues": [{"CpuUtilization[1m].mean()": "92"}],
                }
            ],
            "version": 1.5,
        }

        with patch.dict(
            self.function.os.environ,
            {"OCI_AI_OPS_LOCAL_COMPARTMENT_ID": "ocid1.compartment.oc1..demo"},
        ):
            result = self.invoke(json.dumps(payload).encode("utf-8"))
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 200)
        self.assertEqual(body["alarm"]["alarm_id"], "ocid1.alarm.oc1.iad.demo")
        self.assertEqual(body["alarm"]["resource_id"], "ocid1.instance.oc1.iad.demo")
        self.assertEqual(body["alarm"]["metric_name"], "CpuUtilization")
        self.assertEqual(body["detection"]["classification"], "compute_saturation")

    def test_empty_object_and_wrong_compartment_are_rejected(self) -> None:
        self.assertEqual(self.invoke(b"{}").status_code, 400)

        payload = json.loads(
            (ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8")
        )
        with patch.dict(
            self.function.os.environ,
            {"OCI_AI_OPS_LOCAL_COMPARTMENT_ID": "ocid1.compartment.oc1..other"},
        ):
            result = self.invoke(json.dumps(payload).encode("utf-8"))

        self.assertEqual(result.status_code, 400)

    def test_grouped_raw_alarm_with_multiple_resources_is_rejected(self) -> None:
        payload = {
            "dedupeKey": "grouped-alarm",
            "title": "Grouped CPU alarm",
            "type": "OK_TO_FIRING",
            "severity": "CRITICAL",
            "timestamp": "2026-07-10T18:00:00Z",
            "compartmentId": "ocid1.compartment.oc1..demo",
            "alarmMetaData": [
                {
                    "id": "ocid1.alarm.oc1.iad.demo",
                    "severity": "CRITICAL",
                    "namespace": "oci_computeagent",
                    "query": "CpuUtilization[1m].mean() > 85",
                    "dimensions": [
                        {"resourceId": "ocid1.instance.oc1.iad.one"},
                        {"resourceId": "ocid1.instance.oc1.iad.two"},
                    ],
                }
            ],
        }

        result = self.invoke(json.dumps(payload).encode("utf-8"))

        self.assertEqual(result.status_code, 400)

        payload["alarmMetaData"] = payload["alarmMetaData"] * 2
        payload["alarmMetaData"][0]["dimensions"] = [
            {"resourceId": "ocid1.instance.oc1.iad.one"}
        ]
        payload["alarmMetaData"][1]["dimensions"] = [
            {"resourceId": "ocid1.instance.oc1.iad.two"}
        ]

        result = self.invoke(json.dumps(payload).encode("utf-8"))

        self.assertEqual(result.status_code, 400)

    def test_actionable_monitoring_alarm_without_resource_is_rejected(self) -> None:
        payload = {
            "id": "ocid1.alarm.oc1.iad.demo",
            "title": "CPU alarm without target",
            "type": "OK_TO_FIRING",
            "severity": "CRITICAL",
            "timestamp": "2026-07-10T18:00:00Z",
            "compartmentId": "ocid1.compartment.oc1..demo",
            "namespace": "oci_computeagent",
            "metricName": "CpuUtilization",
        }

        result = self.invoke(json.dumps(payload).encode("utf-8"))

        self.assertEqual(result.status_code, 400)

    def test_missing_database_time_and_timezone_less_alarm_are_rejected(self) -> None:
        database_event = json.loads(
            (ROOT / "samples/alarms/database_archiver_hang.json").read_text(encoding="utf-8")
        )
        database_event.pop("eventTime")
        self.assertEqual(
            self.invoke(json.dumps(database_event).encode("utf-8")).status_code,
            400,
        )

        alarm = json.loads(
            (ROOT / "samples/alarms/compute_cpu_high.json").read_text(encoding="utf-8")
        )
        alarm["timestamp"] = "2026-07-10T18:00:00"
        self.assertEqual(
            self.invoke(json.dumps(alarm).encode("utf-8")).status_code,
            400,
        )

    def test_oversized_payload_is_rejected_before_parsing(self) -> None:
        raw = json.dumps(
            {
                "type": "OK_TO_FIRING",
                "title": "x" * (1024 * 1024),
            }
        ).encode("utf-8")

        result = self.invoke(raw)
        body = json.loads(result.response_data)

        self.assertEqual(result.status_code, 413)
        self.assertEqual(body["message"], "Event payload exceeds the configured size limit.")


if __name__ == "__main__":
    unittest.main()
