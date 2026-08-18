"""RED contracts for the second scope/incident hardening round.

These tests intentionally exercise trust boundaries which must be closed by
the implementation.  They use deterministic clocks and local objects only;
no OCI clients, queues, or network services are involved.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier, Thread
from unittest.mock import patch

from oci_aiops_demo import state
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_timeline import AuthenticatedInvocationScope, IncidentTimeline
from oci_aiops_demo.log_detection_event import LogDetectionEvent
from oci_aiops_demo.models import AlarmPayload
from oci_aiops_demo.orchestrator import AIOpsOrchestrator


ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
NOW_TEXT = "2026-07-30T12:00:00Z"
EVIDENCE = "object://evidence/sha256:" + ("a" * 64)


def _invocation_scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=event.tenancy_id, producer=event.producer,
        resource_id=event.resource["id"], compartment_id=event.resource["compartmentId"],
        source=event.source, event_id=event.event_id, correlation_id=event.correlation_id,
        idempotency_key=event.idempotency_key, payload_ref=event.payload_ref, trusted_now=NOW_TEXT,
        provider_delivery_id=f"delivery-{event.idempotency_key}",
    )


def _scope(**overrides):
    values = {
        "tenant_id": "ocid1.tenancy.oc1..tenant-a",
        "compartment_id": "ocid1.compartment.oc1..compartment-a",
        "producer": "oci.monitoring",
        "resource_id": "ocid1.instance.oc1..instance-a",
        "event_id": "provider-event-42",
    }
    values.update(overrides)
    return state.WorkflowScope(**values)


def _alarm_payload(compartment: str = "local-compartment") -> dict:
    return {
        "type": "OK_TO_FIRING",
        "id": "round2-alarm-1",
        "title": "CPU alert",
        "severity": "CRITICAL",
        "timestamp": "2026-07-30T11:59:00Z",
        "compartmentId": compartment,
        "namespace": "oci_computeagent",
        "query": "CpuUtilization[1m].mean() > 85",
        "dimensions": {"resourceId": "ocid1.instance.oc1..instance-a"},
        "provenance": {"source": "local-fixture"},
    }


def _incident_payload(**overrides):
    payload = {
        "schemaVersion": "1.1",
        "eventId": "event-1",
        "correlationId": "incident-1",
        "idempotencyKey": "caller-key-1",
        "occurredAt": "2026-07-30T11:59:00Z",
        "ingestedAt": "2026-07-30T11:59:01Z",
        "source": "monitoring",
        "producer": "oci.monitoring",
        "tenancyId": "ocid1.tenancy.oc1..tenant-a",
        "sourceQueryOrRule": "listener-v1",
        "resource": {
            "id": "ocid1.database.oc1..db-a",
            "type": "database",
            "compartmentId": "ocid1.compartment.oc1..compartment-a",
        },
        "databaseIdentity": {"dbUniqueName": "orders"},
        "signalType": "availability",
        "severity": "critical",
        "signature": "listener down",
        "dimensions": {"component": "listener-a"},
        "state": "firing",
        "payloadRef": EVIDENCE,
    }
    payload.update(overrides)
    return payload


def _log_payload(**overrides):
    payload = {
        "schemaVersion": "1.0",
        "entity": {"id": "db-a", "type": "database"},
        "source": "DBAlertLogSource",
        "ruleOrQuery": {"id": "fatal-db-error", "version": "1.0"},
        "eventTime": "2026-07-30T11:59:00Z",
        "ingestTime": "2026-07-30T11:59:01Z",
        "signature": "ORA-00600",
        "dimensions": {"severity": "critical"},
        "evidenceReference": "loganalytics://query/work-request-placeholder",
    }
    payload.update(overrides)
    return payload


class ScopeLeaseRound2REDTests(unittest.TestCase):
    def test_orchestrator_rejects_legacy_unscoped_store(self):
        legacy = state.InMemoryWorkflowStore()
        with self.assertRaises((ValueError, TypeError, PermissionError)):
            AIOpsOrchestrator(store=legacy)

    def test_scope_ids_reject_controls_and_delimiter_ambiguity(self):
        with self.assertRaises(ValueError):
            _scope(event_id="event\x1fresource")
        with self.assertRaises(ValueError):
            _scope(resource_id="resource\x00suffix")

    def test_lease_expires_with_injected_clock_and_takeover_has_fencing_token(self):
        clock = [100.0]
        store = state.ScopedWorkflowStore(ttl_seconds=10, clock=lambda: clock[0])
        scope = _scope()
        first = store.reserve(scope, "owner-a")
        self.assertTrue(first.acquired)
        token_a = getattr(first, "fencing_token", None)
        self.assertIsNotNone(token_a, "reservation must return a unique fencing token")
        clock[0] = 111.0
        second = store.reserve(scope, "owner-b")
        self.assertTrue(second.acquired, "expired lease must be takeable")
        token_b = getattr(second, "fencing_token", None)
        self.assertIsNotNone(token_b)
        self.assertNotEqual(token_a, token_b)
        result = AIOpsOrchestrator().run(_alarm_payload())
        with self.assertRaises((TypeError, ValueError, PermissionError, state.ScopeMismatchError)):
            store.put(scope, "owner-a", result, fencing_token=token_a)
        with self.assertRaises((TypeError, ValueError, PermissionError, state.ScopeMismatchError)):
            store.release(scope, "owner-a", fencing_token=token_a)

    def test_expired_lease_takeover_has_one_winner_under_concurrency(self):
        clock = [100.0]
        store = state.ScopedWorkflowStore(ttl_seconds=1, clock=lambda: clock[0])
        scope = _scope()
        original = store.reserve(scope, "owner-a")
        self.assertTrue(original.acquired)
        clock[0] = 102.0
        barrier = Barrier(2)
        outcomes = []

        def attempt(owner):
            barrier.wait()
            try:
                outcomes.append(store.reserve(scope, owner).acquired)
            except Exception:
                outcomes.append(False)

        threads = [Thread(target=attempt, args=(f"owner-{i}",)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(bool(value) for value in outcomes), 1)


class FunctionTrustScopeRound2REDTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fdk = types.ModuleType("fdk")
        fdk.response = types.SimpleNamespace(Response=lambda ctx, **kwargs: types.SimpleNamespace(**kwargs))
        sys.modules["fdk"] = fdk
        path = ROOT / "functions/aiops-agent/func.py"
        spec = importlib.util.spec_from_file_location("aiops_round2_function", path)
        cls.function = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(cls.function)

    def test_local_function_requires_nonempty_configured_trust_scope(self):
        alarm = AlarmPayload.from_dict(_alarm_payload())
        with patch.dict(os.environ, {"OCI_AI_OPS_LOCAL_TENANT_ID": "", "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": "", "OCI_AI_OPS_ALLOWED_COMPARTMENT_ID": ""}, clear=True):
            with self.assertRaises((ValueError, PermissionError)):
                self.function._local_scope_provider({}, alarm)

    def test_local_function_requires_explicit_fixture_provenance(self):
        self.assertFalse(self.function._local_provenance_verifier({}))

    def test_payload_compartment_must_match_trusted_provider_before_lookup(self):
        alarm = AlarmPayload.from_dict(_alarm_payload(compartment="attacker-compartment"))
        provider = self.function._local_scope_provider
        with patch.dict(os.environ, {"OCI_AI_OPS_LOCAL_TENANT_ID": "trusted-tenant", "OCI_AI_OPS_LOCAL_COMPARTMENT_ID": "trusted-compartment"}, clear=False):
            with self.assertRaises((ValueError, PermissionError)):
                provider({}, alarm)


class IncidentEventScopeRound2REDTests(unittest.TestCase):
    def test_tenancy_and_authenticated_producer_are_required(self):
        for field in ("tenancyId", "producer"):
            payload = _incident_payload()
            payload.pop(field)
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    IncidentEvent.from_dict(payload, trusted_now=NOW_TEXT)

    def test_trusted_clock_is_mandatory_and_stale_ingest_is_rejected(self):
        with self.assertRaises(ValueError):
            IncidentEvent.from_dict(_incident_payload())
        stale = _incident_payload(occurredAt="2026-07-29T00:00:00Z", ingestedAt="2026-07-29T00:00:01Z")
        with self.assertRaises(ValueError):
            IncidentEvent.from_dict(stale, trusted_now=NOW_TEXT)

    def test_same_caller_key_cannot_merge_incidents_across_authenticated_scopes(self):
        first = IncidentEvent.from_dict(_incident_payload(), trusted_now=NOW_TEXT)
        second = IncidentEvent.from_dict(
            _incident_payload(
                eventId="event-2",
                tenancyId="ocid1.tenancy.oc1..tenant-b",
                producer="partner.monitoring",
                resource={"id": "ocid1.database.oc1..db-b", "type": "database", "compartmentId": "ocid1.compartment.oc1..compartment-b"},
            ),
            trusted_now=NOW_TEXT,
        )
        timeline = IncidentTimeline({"monitoring": 60})
        first_result = timeline.ingest(first, invocation_scope=_invocation_scope(first))
        second_result = timeline.ingest(second, invocation_scope=_invocation_scope(second))
        self.assertNotEqual(first_result.incident_id, second_result.incident_id)
        self.assertNotEqual(second_result.outcome, "duplicate")


class LogDetectionTrustRound2REDTests(unittest.TestCase):
    def test_event_time_order_is_enforced(self):
        try:
            with self.assertRaises(ValueError):
                LogDetectionEvent.from_dict(
                    _log_payload(eventTime="2026-07-30T12:01:00Z", ingestTime="2026-07-30T12:00:00Z"),
                    trusted_now=NOW,
                )
        except TypeError as exc:
            self.fail(f"automation parser must expose trusted_now: {exc}")

    def test_automation_parse_requires_trusted_now_and_max_age(self):
        try:
            LogDetectionEvent.from_dict(_log_payload(), trusted_now=NOW)
        except TypeError as exc:
            self.fail(f"automation parser must require trusted_now: {exc}")
        stale = _log_payload(eventTime="2026-07-29T00:00:00Z", ingestTime="2026-07-29T00:00:01Z")
        try:
            with self.assertRaises(ValueError):
                LogDetectionEvent.from_dict(stale, trusted_now=NOW, max_age_seconds=60)
        except TypeError as exc:
            self.fail(f"automation parser must expose max_age_seconds: {exc}")


if __name__ == "__main__":
    unittest.main()
