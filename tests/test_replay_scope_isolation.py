"""RED contracts for replay-key scope isolation and durable state ownership.

These tests intentionally describe the state boundary that the production
implementation still needs to expose.  The scope is trusted invocation
metadata; a provider event id is only unique inside that scope.  No OCI or
network calls are used here.
"""

from __future__ import annotations

import json
import unittest

from oci_aiops_demo import state
from oci_aiops_demo.models import AlarmPayload
from oci_aiops_demo.orchestrator import AIOpsOrchestrator
from oci_aiops_demo.state import InMemoryWorkflowStore, WorkflowInProgress


SECRET = "password=correct-horse Bearer replay-secret-token"


def _scope(**overrides):
    values = {
        "tenant_id": "ocid1.tenancy.oc1..tenant-a",
        "compartment_id": "ocid1.compartment.oc1..compartment-a",
        "producer": "oci.monitoring",
        "resource_id": "ocid1.instance.oc1..instance-a",
        "event_id": "provider-event-42",
    }
    values.update(overrides)
    scope_type = getattr(state, "WorkflowScope", None)
    if scope_type is None:
        raise AssertionError(
            "state.WorkflowScope must expose authenticated tenancy, compartment, "
            "producer, resource, and provider-event identity"
        )
    return scope_type(**values)


def _derive(scope):
    derive = getattr(state, "derive_idempotency_key", None)
    if not callable(derive):
        raise AssertionError(
            "state.derive_idempotency_key(scope) must derive a scoped replay key"
        )
    return derive(scope)


def _scoped_store(*, backend=None):
    store_type = getattr(state, "ScopedWorkflowStore", None)
    if store_type is None:
        raise AssertionError(
            "state.ScopedWorkflowStore must expose atomic scoped state operations"
        )
    if backend is None:
        return store_type()
    return store_type(backend=backend)


def _reserve_and_put(store, scope, result, owner_id="worker-a"):
    """All successful writes must follow an owner reservation."""
    reservation = store.reserve(scope, owner_id=owner_id)
    if not getattr(reservation, "acquired", False):
        raise AssertionError("test fixture could not acquire its scoped reservation")
    store.put(
        scope,
        owner_id,
        result,
        fencing_token=reservation.fencing_token,
    )


def _result(*, tenant: str, compartment: str, resource: str, title: str = "CPU alert"):
    payload = {
        "type": "OK_TO_FIRING",
        "id": f"alarm-{tenant}-{resource}",
        "title": title,
        "message": "benign operator context",
        "severity": "CRITICAL",
        "timestamp": "2026-07-30T11:59:00Z",
        "compartmentId": compartment,
        "namespace": "oci_computeagent",
        "query": "CpuUtilization[1m].mean() > 85",
        "metricName": "CpuUtilization",
        "eventID": "provider-event-42",
        "dimensions": {"resourceId": resource},
    }
    return AIOpsOrchestrator().run(payload)


class ReplayScopeIsolationREDTests(unittest.TestCase):
    def test_legacy_event_only_cache_reproducer_is_not_scope_safe(self):
        """Pin the concrete HIGH-2 vulnerability in the shipped local cache."""
        result_a = _result(
            tenant="ocid1.tenancy.oc1..tenant-a",
            compartment="ocid1.compartment.oc1..compartment-a",
            resource="ocid1.instance.oc1..instance-a",
            title="tenant A result",
        )
        legacy = InMemoryWorkflowStore()
        legacy.put("event:provider-event-42", result_a)
        self.assertIsNone(
            legacy.get("event:provider-event-42"),
            "event-only cache keys permit cross-tenant replay; replace with scoped keys",
        )

    def test_same_provider_event_id_cannot_replay_another_authenticated_scope(self):
        scope_a = _scope()
        scope_b = _scope(
            tenant_id="ocid1.tenancy.oc1..tenant-b",
            compartment_id="ocid1.compartment.oc1..compartment-b",
            producer="partner.monitoring",
            resource_id="ocid1.instance.oc1..instance-b",
        )
        self.assertNotEqual(_derive(scope_a), _derive(scope_b))

        store = _scoped_store()
        result_a = _result(
            tenant=scope_a.tenant_id,
            compartment=scope_a.compartment_id,
            resource=scope_a.resource_id,
            title="tenant A result",
        )
        _reserve_and_put(store, scope_a, result_a)
        replay = store.get(scope_b)
        self.assertIsNone(
            replay,
            "a provider event id must not return a result persisted for another scope",
        )

    def test_idempotency_key_is_derived_from_trusted_scope_not_event_id_alone(self):
        base = _scope()
        variants = (
            _scope(tenant_id="ocid1.tenancy.oc1..tenant-b"),
            _scope(compartment_id="ocid1.compartment.oc1..compartment-b"),
            _scope(producer="partner.monitoring"),
            _scope(resource_id="ocid1.instance.oc1..instance-b"),
            _scope(event_id="provider-event-43"),
        )
        keys = {_derive(base), *(_derive(scope) for scope in variants)}
        self.assertEqual(len(keys), len(variants) + 1)
        self.assertNotEqual(_derive(base), "provider-event-42")
        self.assertIn(base.tenant_id, _derive(base))
        self.assertIn(base.compartment_id, _derive(base))

    def test_scope_mismatch_is_rejected_before_cache_lookup(self):
        scope_a = _scope()
        scope_b = _scope(resource_id="ocid1.instance.oc1..instance-b")
        store = _scoped_store()
        _reserve_and_put(store, scope_a, _result(
            tenant=scope_a.tenant_id,
            compartment=scope_a.compartment_id,
            resource=scope_a.resource_id,
        ))
        mismatch_error = getattr(state, "ScopeMismatchError", None)
        if mismatch_error is None:
            self.fail("state.ScopeMismatchError must be raised before a mismatched lookup")
        with self.assertRaises(mismatch_error):
            store.get(scope_b, idempotency_key=_derive(scope_a))

    def test_reservation_is_atomic_rejects_second_owner_and_allows_same_scope_replay(self):
        scope = _scope()
        store = _scoped_store()
        first = store.reserve(scope, owner_id="worker-a")
        self.assertTrue(getattr(first, "acquired", first is True))
        with self.assertRaises(WorkflowInProgress):
            store.reserve(scope, owner_id="worker-b")

        result = _result(
            tenant=scope.tenant_id,
            compartment=scope.compartment_id,
            resource=scope.resource_id,
        )
        store.put(
            scope,
            "worker-a",
            result,
            fencing_token=first.fencing_token,
        )
        replay = store.get(scope)
        self.assertIsNotNone(replay)
        self.assertEqual(replay.alarm.event_id, result.alarm.event_id)

    def test_compact_persisted_result_redacts_secrets_in_ordinary_text(self):
        scope = _scope()
        result = _result(
            tenant=scope.tenant_id,
            compartment=scope.compartment_id,
            resource=scope.resource_id,
            title=f"CPU alert {SECRET}",
        )
        store = _scoped_store()
        _reserve_and_put(store, scope, result)
        replay = store.get(scope)
        self.assertIsNotNone(replay)
        encoded = json.dumps(replay.to_dict())
        self.assertNotIn(SECRET, encoded)
        self.assertIn("CPU alert", encoded)

    def test_direct_put_without_matching_prior_reservation_is_rejected(self):
        scope = _scope()
        store = _scoped_store()
        # The named error is the preferred contract; the existing in-progress
        # error keeps this RED test executable before that class is introduced.
        reservation_error = getattr(state, "ReservationRequiredError", WorkflowInProgress)
        with self.assertRaises(reservation_error):
            store.put(
                scope,
                "worker-a",
                _result(
                    tenant=scope.tenant_id,
                    compartment=scope.compartment_id,
                    resource=scope.resource_id,
                ),
            )

    def test_shared_atomic_backend_survives_store_reconstruction_and_enforces_owner(self):
        backend_type = getattr(state, "InMemoryWorkflowBackend", None)
        if backend_type is None:
            self.fail("state.InMemoryWorkflowBackend must provide a local atomic backend port")
        backend = backend_type()
        completed_scope = _scope(resource_id="ocid1.instance.oc1..completed")
        in_flight_scope = _scope(resource_id="ocid1.instance.oc1..in-flight")

        first_store = _scoped_store(backend=backend)
        completed = _result(
            tenant=completed_scope.tenant_id,
            compartment=completed_scope.compartment_id,
            resource=completed_scope.resource_id,
            title="completed result",
        )
        _reserve_and_put(first_store, completed_scope, completed)
        first_store.reserve(in_flight_scope, owner_id="worker-a")

        reconstructed = _scoped_store(backend=backend)
        replay = reconstructed.get(completed_scope)
        self.assertIsNotNone(replay)
        self.assertEqual(replay.report.title, completed.report.title)
        with self.assertRaises(WorkflowInProgress):
            reconstructed.reserve(in_flight_scope, owner_id="worker-b")

        # A CAS/owner check must still reject a reconstructed writer that did
        # not acquire the in-flight lease.
        with self.assertRaises((
            WorkflowInProgress,
            state.ScopeMismatchError,
            state.ReservationRequiredError,
        )):
            reconstructed.put(in_flight_scope, "worker-b", completed)

    def test_scoped_orchestrator_requires_explicit_trusted_scope_provider(self):
        store = _scoped_store()
        with self.assertRaises((ValueError, TypeError, PermissionError)):
            AIOpsOrchestrator(store=store).run(
                {
                    "type": "OK_TO_FIRING",
                    "id": "alarm-scope-provider-required",
                    "title": "CPU alert",
                    "severity": "CRITICAL",
                    "timestamp": "2026-07-30T11:59:00Z",
                    "compartmentId": "ocid1.compartment.oc1..caller",
                    "namespace": "caller-controlled",
                    "query": "CpuUtilization[1m].mean() > 85",
                    "dimensions": {"resourceId": "ocid1.instance.oc1..caller"},
                    "tenantId": "ocid1.tenancy.oc1..caller",
                    "source": "caller-controlled",
                }
            )

    def test_non_workflow_scope_provider_result_fails_before_cache_lookup(self):
        store = _scoped_store()
        with self.assertRaises(TypeError):
            AIOpsOrchestrator(store=store, scope_provider=lambda payload, alarm: object()).run(
                {
                    "type": "OK_TO_FIRING",
                    "id": "alarm-invalid-provider",
                    "title": "CPU alert",
                    "severity": "CRITICAL",
                    "timestamp": "2026-07-30T11:59:00Z",
                    "compartmentId": "ocid1.compartment.oc1..caller",
                    "namespace": "caller-controlled",
                    "query": "CpuUtilization[1m].mean() > 85",
                    "dimensions": {"resourceId": "ocid1.instance.oc1..caller"},
                }
            )

    def test_explicit_local_scope_provider_ignores_payload_tenant_and_source_substitution(self):
        provider_type = getattr(state, "LocalScopeProvider", None)
        if provider_type is None:
            self.fail("state.LocalScopeProvider must bind process/config metadata as trusted scope")
        provider = provider_type(
            tenant_id="ocid1.tenancy.oc1..trusted",
            compartment_id="ocid1.compartment.oc1..trusted",
            producer="local-fixture",
        )
        payload = {
            "type": "OK_TO_FIRING",
            "id": "alarm-local-provider",
            "title": "CPU alert",
            "severity": "CRITICAL",
            "timestamp": "2026-07-30T11:59:00Z",
            "compartmentId": "ocid1.compartment.oc1..attacker",
            "namespace": "attacker-source",
            "source": "attacker-source",
            "tenantId": "ocid1.tenancy.oc1..attacker",
            "query": "CpuUtilization[1m].mean() > 85",
            "dimensions": {"resourceId": "ocid1.instance.oc1..target"},
        }
        alarm = AlarmPayload.from_dict(payload)
        resolved = provider(payload, alarm)
        self.assertIsInstance(resolved, state.WorkflowScope)
        self.assertEqual(resolved.tenant_id, "ocid1.tenancy.oc1..trusted")
        self.assertEqual(resolved.compartment_id, "ocid1.compartment.oc1..trusted")
        self.assertEqual(resolved.producer, "local-fixture")
        self.assertNotIn("attacker", _derive(resolved))


if __name__ == "__main__":
    unittest.main()
