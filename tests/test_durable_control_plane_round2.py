"""RED contracts for the remaining durable control-plane findings.

These tests are deliberately local-only.  The fakes describe the conditional
ports that a deployment adapter must provide; they are not production stores
and must not be used to make the demo claim OCI durability.
"""

from __future__ import annotations

import importlib.util
import os
import re
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier, Lock, Thread
from unittest.mock import patch

from oci_aiops_demo import governed_approval as approval
from oci_aiops_demo import scheduled_detection_rules as scheduled
from oci_aiops_demo import state
from tests.scheduled_fixtures import scheduled_inputs


ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
NOW_TEXT = "2026-07-30T12:00:00Z"
SECRET = b"durable-control-plane-local-test-only"


def _rule() -> scheduled.ScheduledDetectionRule:
    return scheduled.ScheduledDetectionRule.from_dict(
        {
            "id": "absence-round2",
            "version": "1.0",
            "kind": "absence",
            "frequencySeconds": 300,
            "lateArrivalAllowanceSeconds": 60,
            "overlapSeconds": 60,
            "threshold": 1,
        }
    )


COMPLETE_HEALTH = {
    "requiredCollectionFresh": True,
    "scheduledTaskSucceeded": True,
    "parserHealthy": True,
}


class LegacyAbsenceContractREDTests(unittest.TestCase):
    """The public compatibility helper must use the hardened evaluator."""

    def test_legacy_helper_cannot_trigger_without_a_trusted_clock(self) -> None:
        result = scheduled.evaluate_absence(
            _rule(), observed_count=0, required_collection_fresh=True
        )
        self.assertEqual(result.state, "inconclusive")
        self.assertFalse(result.triggered)

    def test_legacy_helper_rejects_boolean_health_and_untyped_counts(self) -> None:
        # A bool is an int subclass in Python and must not be accepted as a
        # measured observation count.  The public helper should return the
        # same fail-closed result as the complete scheduled evaluator.
        try:
            result = scheduled.evaluate_absence(
                _rule(),
                observed_count=True,
                required_collection_fresh=True,
                trusted_now=NOW_TEXT,
            )
        except TypeError as exc:
            self.fail(f"evaluate_absence lacks the hardened clock/type contract: {exc}")
        self.assertIn(result.state, {"inconclusive", "rejected"})
        self.assertFalse(result.triggered)

    def test_legacy_helper_delegates_parser_collector_and_window_health(self) -> None:
        rule = _rule()
        inputs = scheduled_inputs(
            rule,
            observations=[],
            health={**COMPLETE_HEALTH, "parserHealthy": None},
            evaluated_at=NOW_TEXT,
            trusted_now=NOW_TEXT,
        )
        expected = scheduled.evaluate_scheduled(
            rule,
            evaluated_at=NOW_TEXT,
            **inputs,
        )
        try:
            result = scheduled.evaluate_absence(
                rule,
                evaluated_at=NOW_TEXT,
                **inputs,
            )
        except TypeError as exc:
            self.fail(f"evaluate_absence does not delegate the hardened contract: {exc}")
        self.assertEqual(result.state, expected.state)
        self.assertFalse(result.triggered)


class _AtomicReplayBackend:
    """A tiny conditional backend double, standing in for durable NoSQL."""

    def __init__(self) -> None:
        self._lock = Lock()
        self.markers: set[str] = set()

    def conditional_consume(self, marker: str) -> bool:
        with self._lock:
            if marker in self.markers:
                return False
            self.markers.add(marker)
            return True

    def conditional_consume_all(self, markers: tuple[str, ...]) -> bool:
        with self._lock:
            if any(marker in self.markers for marker in markers):
                return False
            self.markers.update(markers)
            return True


class DurableReplayPortREDTests(unittest.TestCase):
    def test_reconstructed_replay_wrappers_share_an_injected_backend(self) -> None:
        backend = _AtomicReplayBackend()
        try:
            first = approval.ReplayStore(backend=backend)
            second = approval.ReplayStore(backend=backend)
        except TypeError as exc:
            self.fail(f"ReplayStore lacks an injected durable backend port: {exc}")
        self.assertTrue(first.consume_once("nonce:one"))
        self.assertFalse(second.consume_once("nonce:one"))

        first_ledger = approval.LocalNonceLedger(store=first)
        second_ledger = approval.LocalNonceLedger(store=second)
        self.assertTrue(first_ledger.consume("nonce-two"))
        self.assertFalse(second_ledger.consume("nonce-two"))

    def test_conditional_consume_is_single_winner_across_reconstructed_instances(self) -> None:
        backend = _AtomicReplayBackend()
        try:
            stores = [approval.ReplayStore(backend=backend) for _ in range(8)]
        except TypeError as exc:
            self.fail(f"ReplayStore lacks an injected durable backend port: {exc}")
        barrier = Barrier(len(stores))
        outcomes: list[bool] = []

        def attempt(store: approval.ReplayStore) -> None:
            barrier.wait()
            outcomes.append(store.consume_once("execution:one"))

        threads = [Thread(target=attempt, args=(store,)) for store in stores]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(bool(value) for value in outcomes), 1)

    def test_related_nonce_and_execution_markers_are_consumed_atomically(self) -> None:
        backend = _AtomicReplayBackend()
        first = approval.ReplayStore(backend=backend)
        second = approval.ReplayStore(backend=backend)
        markers = ("nonce:atomic", "execution:atomic")
        self.assertTrue(first.consume_all_once(markers))
        self.assertFalse(second.consume_all_once(("nonce:other", "execution:atomic")))
        self.assertNotIn("nonce:other", backend.markers)

    def test_failure_after_consume_cannot_reopen_marker_after_restart(self) -> None:
        backend = _AtomicReplayBackend()
        try:
            first = approval.ReplayStore(backend=backend)
        except TypeError as exc:
            self.fail(f"ReplayStore lacks an injected durable backend port: {exc}")
        self.assertTrue(first.consume_once("execution:after-consume"))
        # Simulate a worker crash after the conditional write.  A fresh
        # wrapper must observe the consumed marker and refuse re-execution.
        restarted = approval.ReplayStore(backend=backend)
        self.assertFalse(restarted.consume_once("execution:after-consume"))


class _DurableWorkflowBackend:
    """Deterministic proxy standing in for an authenticated durable adapter."""

    durable = True

    def __init__(self) -> None:
        self._inner = state.InMemoryWorkflowBackend()

    def conditional_reserve(self, *args, **kwargs):
        return self._inner.conditional_reserve(*args, **kwargs)

    def conditional_get(self, *args, **kwargs):
        return self._inner.conditional_get(*args, **kwargs)

    def conditional_renew(self, *args, **kwargs):
        return self._inner.conditional_renew(*args, **kwargs)

    def conditional_put(self, *args, **kwargs):
        return self._inner.conditional_put(*args, **kwargs)

    def conditional_release(self, *args, **kwargs):
        return self._inner.conditional_release(*args, **kwargs)


def _scope(**overrides) -> state.WorkflowScope:
    values = {
        "tenant_id": "ocid1.tenancy.oc1..tenant-a",
        "compartment_id": "ocid1.compartment.oc1..compartment-a",
        "producer": "oci.monitoring",
        "resource_id": "ocid1.instance.oc1..instance-a",
        "event_id": "provider-event-1",
    }
    values.update(overrides)
    return state.WorkflowScope(**values)


class DurableWorkflowPortREDTests(unittest.TestCase):
    def test_scoped_store_exposes_an_injected_conditional_backend_port(self) -> None:
        backend = _DurableWorkflowBackend()
        first = state.ScopedWorkflowStore(backend=backend)
        second = state.ScopedWorkflowStore(backend=backend)
        scope_a = _scope()
        scope_b = _scope(tenant_id="ocid1.tenancy.oc1..tenant-b")

        try:
            reservation = first.reserve(scope_a, "worker-a")
        except (AttributeError, TypeError, NotImplementedError) as exc:
            self.fail(f"ScopedWorkflowStore does not use a conditional durable backend port: {exc}")
        self.assertTrue(reservation.acquired)
        with self.assertRaises(state.WorkflowInProgress):
            second.reserve(scope_a, "worker-b")
        # The same provider event and resource IDs in another tenancy must be
        # a distinct key, and stale fencing tokens must never regain ownership.
        other = second.reserve(scope_b, "worker-b")
        self.assertTrue(other.acquired)
        with self.assertRaises((ValueError, TypeError, state.ScopeMismatchError)):
            second.renew(scope_a, "worker-a", fencing_token=(other.fencing_token or -1))

    def test_in_memory_workflow_adapter_is_explicitly_local_only(self) -> None:
        backend = state.InMemoryWorkflowBackend()
        self.assertTrue(
            bool(getattr(backend, "local_only", False)),
            "the in-memory adapter must be explicitly marked local-only",
        )


class TerraformDurableSchemaREDTests(unittest.TestCase):
    def test_nosql_schema_binds_authenticated_scope_and_workflow_fencing_fields(self) -> None:
        source = (ROOT / "infra/terraform/main.tf").read_text(encoding="utf-8")
        ddl_match = re.search(r"ddl_statement\s*=\s*<<-EOT(?P<ddl>.*?)\n\s*EOT", source, re.S)
        self.assertIsNotNone(ddl_match, "workflow NoSQL DDL must be present")
        ddl = ddl_match.group("ddl").lower()

        required_columns = (
            "tenancy_id",
            "compartment_id",
            "producer",
            "resource_id",
            "event_id",
            "workflow_key",
            "incident_id",
            "execution_generation",
            "state_version",
            "lease_expires_at",
            "fencing_token",
            "ttl",
        )
        for column in required_columns:
            with self.subTest(column=column):
                self.assertRegex(ddl, rf"\b{re.escape(column)}\b\s+[a-z]+")

        # The shard expression itself contains parentheses, so match through
        # the final DDL closing parenthesis rather than stopping at SHARD(...).
        primary_key = re.search(r"primary\s+key\s*\((?P<key>.*)\)\s*$", ddl, re.S)
        self.assertIsNotNone(primary_key, "workflow table must declare a primary key")
        key_text = primary_key.group("key")
        for column in ("tenancy_id", "compartment_id", "producer", "resource_id", "event_id", "workflow_key"):
            with self.subTest(primary_key_column=column):
                self.assertIn(column, key_text)

        self.assertNotRegex(
            key_text,
            r"shard\(\s*incident_id\s*\)\s*,\s*idempotency_key\s*$",
            "caller-only incident/idempotency identity must not be the sole shard key",
        )


class FunctionProductionAdapterREDTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fdk = types.ModuleType("fdk")
        fdk.response = types.SimpleNamespace(
            Response=lambda ctx, **kwargs: types.SimpleNamespace(**kwargs)
        )
        sys.modules["fdk"] = fdk
        path = ROOT / "functions/aiops-agent/func.py"
        spec = importlib.util.spec_from_file_location("aiops_round2_function", path)
        cls.function = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(cls.function)

    def test_configuration_strings_alone_cannot_claim_production_adapters(self) -> None:
        with patch.dict(
            os.environ,
            {"OCI_AI_OPS_PRODUCTION_ADAPTER": "configured"},
            clear=False,
        ):
            self.assertFalse(self.function._production_adapters_available())

    def test_production_seam_requires_injected_durable_backend_and_authenticated_scope_provider(self) -> None:
        backend = _DurableWorkflowBackend()
        unauthenticated = lambda payload, alarm: None
        try:
            available_without_auth = self.function._production_adapters_available(
                durable_backend=backend,
                scope_provider=unauthenticated,
            )
        except TypeError as exc:
            self.fail(f"production adapter seam lacks explicit injected dependencies: {exc}")
        self.assertFalse(available_without_auth)

        def authenticated_scope_provider(payload, alarm):
            return None

        authenticated_scope_provider.authenticated = True
        try:
            available = self.function._production_adapters_available(
                durable_backend=backend,
                scope_provider=authenticated_scope_provider,
            )
        except TypeError as exc:
            self.fail(f"production adapter seam lacks explicit injected dependencies: {exc}")
        self.assertTrue(available)


if __name__ == "__main__":
    unittest.main()
