import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from oci_aiops_demo import governed_approval
from oci_aiops_demo.orchestrator import AIOpsOrchestrator
from oci_aiops_demo import state
from tests.test_replay_scope_isolation import _result, _scope
from tests.test_security_resilience import (
    LOCAL_COMPARTMENT,
    LOCAL_PRODUCER,
    LOCAL_TENANT,
    _gate_for_grant,
    scoped_orchestrator,
)


ROOT = Path(__file__).resolve().parents[1]


class StateDurabilityRound4Tests(unittest.TestCase):
    def test_backend_snapshot_round_trip_and_restart_preserves_replay(self):
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend)
        scope = _scope()
        reservation = store.reserve(scope, "worker-a")
        result = _result(tenant=scope.tenant_id, compartment=scope.compartment_id, resource=scope.resource_id)
        store.put(scope, "worker-a", result, fencing_token=reservation.fencing_token)

        restarted = state.InMemoryWorkflowBackend.from_json(backend.to_json())
        replay = state.ScopedWorkflowStore(backend=restarted).get(scope)
        self.assertEqual(replay.report.title, result.report.title)
        next_reservation = state.ScopedWorkflowStore(backend=restarted).reserve(_scope(event_id="next"), "worker-b")
        self.assertGreater(next_reservation.fencing_token, reservation.fencing_token)

    def test_backend_snapshot_rejects_malformed_version_and_scope(self):
        backend = state.InMemoryWorkflowBackend()
        for payload in ({"schemaVersion": 99}, {"schemaVersion": 1, "nextFencingToken": 0, "results": [{"key": "wrong"}]}):
            with self.assertRaises(ValueError):
                state.InMemoryWorkflowBackend.from_dict(payload)
        snapshot = backend.to_dict()
        snapshot["nextFencingToken"] = -1
        with self.assertRaises(ValueError):
            state.InMemoryWorkflowBackend.from_dict(snapshot)
        with self.assertRaises(ValueError):
            state.InMemoryWorkflowBackend.from_json("not-json")

    def test_backend_snapshot_rejects_oversized_json_before_parsing(self):
        oversized = (
            '"'
            + "x" * state.InMemoryWorkflowBackend.MAX_SERIALIZED_SNAPSHOT_BYTES
            + '"'
        )
        with mock.patch.object(
            state.json,
            "loads",
            side_effect=AssertionError("oversized input reached json.loads"),
        ) as loads:
            with self.assertRaises(state.ResultTooLargeError):
                state.InMemoryWorkflowBackend.from_json(oversized)
        loads.assert_not_called()

    def test_backend_snapshot_json_rejects_recursion_and_invalid_structures(self):
        deeply_nested = "[" * 2_000 + "0" + "]" * 2_000
        invalid_record = {
            "schemaVersion": state.InMemoryWorkflowBackend.SERIALIZATION_VERSION,
            "expiryBasis": state.InMemoryWorkflowBackend.EXPIRY_BASIS,
            "nextFencingToken": 0,
            "results": [None],
        }
        duplicate_member = (
            '{"schemaVersion":2,"expiryBasis":"unix-epoch-seconds",'
            '"nextFencingToken":0,"results":[],"results":[]}'
        )
        nonstandard_number = (
            '{"schemaVersion":2,"expiryBasis":"unix-epoch-seconds",'
            '"nextFencingToken":NaN,"results":[]}'
        )
        for serialized in (
            deeply_nested,
            json.dumps(invalid_record),
            json.dumps([]),
            duplicate_member,
            nonstandard_number,
        ):
            with self.subTest(serialized_prefix=serialized[:32]):
                with self.assertRaises(ValueError):
                    state.InMemoryWorkflowBackend.from_json(serialized)

    def test_snapshot_recomputes_size_rejects_duplicate_keys_and_is_detached(self):
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend)
        scope = _scope(event_id="snapshot-integrity")
        reservation = store.reserve(scope, "worker-a")
        store.put(scope, "worker-a", _result(
            tenant=scope.tenant_id, compartment=scope.compartment_id,
            resource=scope.resource_id,
        ), fencing_token=reservation.fencing_token)
        snapshot = backend.to_dict()
        snapshot["results"][0]["scope"]["tenant_id"] = "tampered"
        self.assertNotEqual(next(iter(backend.results.values())).scope.tenant_id, "tampered")

        valid = backend.to_dict()
        wrong_size = backend.to_dict()
        wrong_size["results"][0]["sizeBytes"] += 1
        with self.assertRaises(ValueError):
            state.InMemoryWorkflowBackend.from_dict(wrong_size)
        duplicate = backend.to_dict()
        duplicate["results"].append(dict(duplicate["results"][0]))
        with self.assertRaises(ValueError):
            state.InMemoryWorkflowBackend.from_dict(duplicate)
        restarted = state.InMemoryWorkflowBackend.from_dict(valid)
        with self.assertRaises(state.ResultTooLargeError):
            state.ScopedWorkflowStore(backend=restarted, max_entries=1, max_bytes=1)

    def test_snapshot_fencing_counter_must_cover_every_persisted_generation(self):
        now = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        backend = state.InMemoryWorkflowBackend()
        orchestrator = scoped_orchestrator(backend=backend, governed_now=now)
        pending = []
        for name in ("database_listener_down.json", "database_archiver_hang.json"):
            pending.append(
                orchestrator.run(
                    json.loads(
                        (ROOT / "samples" / "alarms" / name).read_text(
                            encoding="utf-8"
                        )
                    )
                )
            )
        maximum = max(
            result.governed_execution.execution_generation for result in pending
        )
        self.assertEqual(backend.next_fencing_token, maximum)
        for rolled_back in (True, 0, maximum - 1):
            with self.subTest(next_fencing_token=rolled_back):
                snapshot = backend.to_dict()
                snapshot["nextFencingToken"] = rolled_back
                with self.assertRaises(ValueError):
                    state.InMemoryWorkflowBackend.from_dict(snapshot)

        restarted_backend = state.InMemoryWorkflowBackend.from_dict(
            backend.to_dict()
        )
        restarted = state.ScopedWorkflowStore(backend=restarted_backend)
        scope = orchestrator._scope_for({}, pending[-1].alarm)
        checkpoint, generation = restarted.pending_checkpoint(scope)
        self.assertGreater(
            generation,
            checkpoint.governed_execution.execution_generation,
        )
        _, reservation = restarted.claim_pending(
            scope,
            "resumer",
            expected_generation=generation,
        )
        with self.assertRaises(
            (state.ReservationRequiredError, state.ScopeMismatchError)
        ):
            restarted.put(
                scope,
                "stale-worker",
                checkpoint,
                fencing_token=checkpoint.governed_execution.execution_generation,
            )
        self.assertEqual(reservation.fencing_token, generation)

    def test_pending_checkpoint_retention_outlives_lease_and_restart(self):
        """Governed approval checkpoints survive worker expiry and JSON restart."""
        from tests.test_security_resilience import scoped_orchestrator

        source = scoped_orchestrator(
            governed_now=datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        )
        pending = source.run(
            json.loads(
                (ROOT / "samples" / "alarms" / "database_listener_down.json").read_text(
                    encoding="utf-8"
                )
            )
        )
        self.assertEqual(pending.evaluation.status, "PENDING_APPROVAL")
        self.assertIsNotNone(pending.governed_execution)
        scope = source._scope_for({}, pending.alarm)

        clock = [100.0]
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(
            backend=backend,
            ttl_seconds=10,
            pending_checkpoint_retention_seconds=200,
            clock=lambda: clock[0],
        )
        reservation = store.reserve(scope, "worker-a")
        store.put(scope, "worker-a", pending, fencing_token=reservation.fencing_token)
        self.assertEqual(backend.results[store._key(scope)].expires_at, 300.0)

        # The worker lease has expired, but the durable pending checkpoint has
        # not.  A restarted backend keeps the original absolute expiry.
        clock[0] = 111.0
        serialized = backend.to_json()
        restarted_backend = state.InMemoryWorkflowBackend.from_json(serialized)
        restarted = state.ScopedWorkflowStore(
            backend=restarted_backend,
            ttl_seconds=10,
            pending_checkpoint_retention_seconds=200,
            clock=lambda: clock[0],
        )
        checkpoint, generation = restarted.pending_checkpoint(scope)
        self.assertEqual(checkpoint.evaluation.status, "PENDING_APPROVAL")
        self.assertGreater(
            generation,
            checkpoint.governed_execution.execution_generation,
        )
        resumer = AIOpsOrchestrator(
            store=restarted,
            scope_provider=state.LocalScopeProvider(
                tenant_id=LOCAL_TENANT,
                compartment_id=LOCAL_COMPARTMENT,
                producer=LOCAL_PRODUCER,
            ),
            worker_id="resumer",
        )
        governed_now = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        binding = resumer._pending_authorization_binding(
            checkpoint,
            now=governed_now,
        )
        secret = b"demo-test-secret-at-least-32-bytes"
        grant = governed_approval.sign_grant(
            {
                **binding,
                "approverIdentity": "operator@example.com",
                "nonce": "post-lease-restart-resume",
                "issuedAt": governed_now.isoformat().replace("+00:00", "Z"),
                "expiresAt": (
                    governed_now + timedelta(minutes=10)
                ).isoformat().replace("+00:00", "Z"),
            },
            secret,
        )
        replay = governed_approval.ReplayStore()
        resumed = resumer.resume_with_approval(
            checkpoint,
            authorization=grant,
            execution_gate=_gate_for_grant(
                checkpoint,
                grant,
                binding,
                secret,
                governed_now,
                replay,
            ),
            replay_store=replay,
            secret=secret,
            now=governed_now,
            authorized_approvers={"operator@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        self.assertEqual(resumed.evaluation.status, "APPROVED")
        self.assertEqual(
            resumed.governed_execution.execution_generation,
            generation,
        )

        # A separate restart from the same pre-resume snapshot proves that
        # retention is absolute rather than renewed by reconstruction.
        boundary_backend = state.InMemoryWorkflowBackend.from_json(serialized)
        boundary_store = state.ScopedWorkflowStore(
            backend=boundary_backend,
            ttl_seconds=10,
            pending_checkpoint_retention_seconds=200,
            clock=lambda: clock[0],
        )
        clock[0] = 300.0
        with self.assertRaises(state.ReservationRequiredError):
            boundary_store.pending_checkpoint(scope)

    def test_pending_checkpoint_retention_must_exceed_lease_ttl(self):
        with self.assertRaises(ValueError):
            state.ScopedWorkflowStore(ttl_seconds=10, pending_checkpoint_retention_seconds=10)
        self.assertEqual(
            state.ScopedWorkflowStore(ttl_seconds=10).pending_checkpoint_retention_seconds,
            86_400,
        )

    def test_cache_count_pressure_preserves_pending_and_rejects_terminal(self):
        source = scoped_orchestrator(
            governed_now=datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        )
        pending = source.run(json.loads(
            (ROOT / "samples" / "alarms" / "database_listener_down.json").read_text(
                encoding="utf-8"
            )
        ))
        pending_scope = source._scope_for({}, pending.alarm)
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, max_entries=1)
        first = store.reserve(pending_scope, "worker-a")
        store.put(pending_scope, "worker-a", pending, fencing_token=first.fencing_token)

        terminal_scope = _scope(event_id="terminal-under-pressure")
        terminal_reservation = store.reserve(terminal_scope, "worker-b")
        with self.assertRaises(state.ResultTooLargeError):
            store.put(
                terminal_scope,
                "worker-b",
                _result(
                    tenant=terminal_scope.tenant_id,
                    compartment=terminal_scope.compartment_id,
                    resource=terminal_scope.resource_id,
                ),
                fencing_token=terminal_reservation.fencing_token,
            )
        self.assertEqual(store.get(pending_scope).evaluation.status, "PENDING_APPROVAL")
        # Rejection does not consume the writer lease, allowing explicit cleanup.
        store.release(terminal_scope, "worker-b", fencing_token=terminal_reservation.fencing_token)

    def test_cache_count_pressure_evicts_terminal_before_pending(self):
        source = scoped_orchestrator(
            governed_now=datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        )
        terminal_scope = _scope(event_id="terminal-before-pending")
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, max_entries=1)
        terminal_reservation = store.reserve(terminal_scope, "worker-a")
        store.put(
            terminal_scope,
            "worker-a",
            _result(
                tenant=terminal_scope.tenant_id,
                compartment=terminal_scope.compartment_id,
                resource=terminal_scope.resource_id,
            ),
            fencing_token=terminal_reservation.fencing_token,
        )
        pending = source.run(json.loads(
            (ROOT / "samples" / "alarms" / "database_listener_down.json").read_text(
                encoding="utf-8"
            )
        ))
        pending_scope = source._scope_for({}, pending.alarm)
        pending_reservation = store.reserve(pending_scope, "worker-b")
        store.put(pending_scope, "worker-b", pending, fencing_token=pending_reservation.fencing_token)
        self.assertIsNone(store.get(terminal_scope))
        self.assertEqual(store.get(pending_scope).evaluation.status, "PENDING_APPROVAL")

    def test_generic_replacement_cannot_overwrite_retained_pending_checkpoint(self):
        source = scoped_orchestrator(
            governed_now=datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        )
        pending = source.run(json.loads(
            (ROOT / "samples" / "alarms" / "database_listener_down.json").read_text(
                encoding="utf-8"
            )
        ))
        pending_scope = source._scope_for({}, pending.alarm)
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, ttl_seconds=10)
        initial = store.reserve(pending_scope, "worker-a")
        store.put(pending_scope, "worker-a", pending, fencing_token=initial.fencing_token)

        replacement = store.reserve(pending_scope, "worker-b", replace_existing=True)
        self.assertFalse(replacement.acquired)
        self.assertNotIn(store._key(pending_scope), backend.inflight)
        self.assertEqual(store.get(pending_scope).evaluation.status, "PENDING_APPROVAL")

    def test_cache_byte_pressure_preserves_pending_and_rejects_second_pending(self):
        source = scoped_orchestrator(
            governed_now=datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
        )
        pending = source.run(json.loads(
            (ROOT / "samples" / "alarms" / "database_listener_down.json").read_text(
                encoding="utf-8"
            )
        ))
        pending_scope = source._scope_for({}, pending.alarm)
        second_scope = _scope(event_id="second-pending-under-pressure")
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, max_bytes=10**6)
        first = store.reserve(pending_scope, "worker-a")
        store.put(pending_scope, "worker-a", pending, fencing_token=first.fencing_token)
        pending_size = backend.results[store._key(pending_scope)].size_bytes
        second_size = state._serialized_result_size(pending)
        store.max_bytes = pending_size + second_size - 1

        second = store.reserve(second_scope, "worker-b")
        with self.assertRaises(state.ResultTooLargeError):
            store.put(second_scope, "worker-b", pending, fencing_token=second.fencing_token)
        self.assertEqual(store.get(pending_scope).evaluation.status, "PENDING_APPROVAL")
        store.release(second_scope, "worker-b", fencing_token=second.fencing_token)

    def test_oversized_replacement_retains_existing_idempotency_result(self):
        clock = [100.0]
        store = state.InMemoryWorkflowStore(max_bytes=5000, clock=lambda: clock[0])
        result = _result(tenant="t", compartment="c", resource="r", title="original")
        store.get_or_reserve("scope:key")
        store.put("scope:key", result)
        self.assertIsNotNone(store.get("scope:key"))
        store.get_or_reserve("scope:key")
        oversized = _result(tenant="t", compartment="c", resource="r", title="x" * 10000)
        store.put("scope:key", oversized)
        self.assertTrue(store.get("scope:key").report.title.startswith("original"))

    def test_expired_lease_cannot_write_after_new_fencing_generation(self):
        clock = [100.0]
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, ttl_seconds=10, clock=lambda: clock[0])
        scope = _scope()
        old = store.reserve(scope, "worker-a")
        clock[0] = 111.0
        new = store.reserve(scope, "worker-b")
        self.assertGreater(new.fencing_token, old.fencing_token)
        with self.assertRaises((state.ReservationRequiredError, state.ScopeMismatchError)):
            store.put(scope, "worker-a", _result(tenant=scope.tenant_id, compartment=scope.compartment_id, resource=scope.resource_id), fencing_token=old.fencing_token)

    def test_scoped_backend_oversized_new_write_is_not_successful_or_releasable_implicitly(self):
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, max_bytes=5000)
        scope = _scope(event_id="oversized-new")
        reservation = store.reserve(scope, "worker-a")
        oversized = _result(tenant=scope.tenant_id, compartment=scope.compartment_id, resource=scope.resource_id, title="x" * 10000)
        with self.assertRaises(state.ResultTooLargeError):
            store.put(scope, "worker-a", oversized, fencing_token=reservation.fencing_token)
        self.assertIsNone(store.get(scope))
        with self.assertRaises(state.WorkflowInProgress):
            store.reserve(scope, "worker-b")
        store.release(scope, "worker-a", fencing_token=reservation.fencing_token)

    def test_scoped_backend_oversized_replacement_preserves_completed_result(self):
        backend = state.InMemoryWorkflowBackend()
        store = state.ScopedWorkflowStore(backend=backend, max_bytes=5000)
        scope = _scope(event_id="oversized-replacement")
        first = store.reserve(scope, "worker-a")
        original = _result(tenant=scope.tenant_id, compartment=scope.compartment_id, resource=scope.resource_id, title="original")
        store.put(scope, "worker-a", original, fencing_token=first.fencing_token)
        replacement = store.reserve(scope, "worker-b", replace_existing=True)
        oversized = _result(tenant=scope.tenant_id, compartment=scope.compartment_id, resource=scope.resource_id, title="x" * 10000)
        with self.assertRaises(state.ResultTooLargeError):
            store.put(scope, "worker-b", oversized, fencing_token=replacement.fencing_token)
        self.assertTrue(store.get(scope).report.title.startswith("original"))
        store.release(scope, "worker-b", fencing_token=replacement.fencing_token)


if __name__ == "__main__":
    unittest.main()
