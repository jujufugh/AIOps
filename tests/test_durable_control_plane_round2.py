"""RED contracts for the remaining durable control-plane findings.

These tests are deliberately local-only.  The fakes describe the conditional
ports that a deployment adapter must provide; they are not production stores
and must not be used to make the demo claim OCI durability.
"""

from __future__ import annotations

import hashlib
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
    """A tiny conditional backend double, standing in for durable storage."""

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
    """Local shape-complete proxy; this is not a live database adapter."""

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

    def conditional_pending_checkpoint(self, *args, **kwargs):
        return self._inner.conditional_pending_checkpoint(*args, **kwargs)

    def conditional_claim_pending(self, *args, **kwargs):
        return self._inner.conditional_claim_pending(*args, **kwargs)


class _TerminalOnlyWorkflowBackend:
    """Incomplete proxy that omits governed-approval checkpoint operations."""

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
    def test_scope_digest_uses_the_canonical_length_prefixed_trusted_scope(self) -> None:
        scope = _scope()
        parts = (
            scope.tenant_id,
            scope.compartment_id,
            scope.producer,
            scope.resource_id,
            scope.event_id,
        )
        canonical = b"".join(
            len(part.encode("utf-8")).to_bytes(4, "big")
            + part.encode("utf-8")
            for part in parts
        )

        digest = state.derive_scope_digest(scope)

        self.assertEqual(digest, hashlib.sha256(canonical).hexdigest())
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_complete_backend_shape_includes_governed_approval_methods(self) -> None:
        complete = _DurableWorkflowBackend()

        self.assertTrue(state.has_complete_conditional_workflow_backend(complete))
        self.assertFalse(
            state.has_complete_conditional_workflow_backend(
                _TerminalOnlyWorkflowBackend()
            )
        )
        self.assertIn(
            "conditional_pending_checkpoint",
            state.CONDITIONAL_WORKFLOW_BACKEND_METHODS,
        )
        self.assertIn(
            "conditional_claim_pending",
            state.CONDITIONAL_WORKFLOW_BACKEND_METHODS,
        )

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


class TerraformADBControlStateContractTests(unittest.TestCase):
    def test_terraform_attaches_existing_adb_without_provisioning_it(self) -> None:
        main = (ROOT / "infra/terraform/main.tf").read_text(encoding="utf-8")
        variables = (ROOT / "infra/terraform/variables.tf").read_text(
            encoding="utf-8"
        )
        outputs = (ROOT / "infra/terraform/outputs.tf").read_text(encoding="utf-8")
        terraform = "\n".join((main, variables, outputs)).lower()

        self.assertNotIn('resource "oci_nosql_table"', terraform)
        self.assertNotIn("nosql_max_storage_gb", terraform)
        self.assertNotRegex(
            main,
            r'resource\s+"oci_database_autonomous_database"',
            "the reference stack must not provision or mutate an ADB",
        )
        self.assertIn(
            'data "oci_database_autonomous_database" "workflow"',
            main,
        )
        self.assertIn('resource "oci_queue_queue" "workflow"', main)
        self.assertIn('resource "oci_objectstorage_bucket" "evidence"', main)
        self.assertIn('variable "workflow_adb_id"', variables)
        self.assertIn('variable "workflow_schema_name"', variables)
        self.assertIn('output "workflow_adb_id"', outputs)
        self.assertIn('output "workflow_schema_name"', outputs)
        for secret_field in ("admin_password", "db_password"):
            with self.subTest(secret_field=secret_field):
                self.assertNotIn(secret_field, terraform)

        readme = (ROOT / "infra/terraform/README.md").read_text(encoding="utf-8")
        self.assertNotIn("event journal", readme.lower())
        self.assertIn("bounded-retention transport/replay", readme)
        self.assertIn("derived, redacted, post-commit searchable", readme)

    def test_v001_defines_all_authoritative_control_state_relations(self) -> None:
        migration = (
            ROOT / "infra/adb/migrations/V001__aiops_control_state.sql"
        ).read_text(encoding="utf-8")
        tables = set(re.findall(r"(?im)^create table\s+(\w+)", migration))
        self.assertEqual(
            tables,
            {
                "aiops_workflow_checkpoint",
                "aiops_control_record_version",
                "aiops_idempotency_record",
                "aiops_replay_marker",
                "aiops_problem_record_version",
                "aiops_evidence_manifest",
                "aiops_transactional_outbox",
            },
        )

        for required_column in (
            "tenancy_id",
            "compartment_id",
            "producer",
            "resource_id",
            "event_id",
            "scope_digest",
            "idempotency_key",
            "state_version",
            "execution_generation",
            "fencing_token",
            "lease_expires_on",
            "checkpoint_expires_on",
            "replay_group_id",
            "record_kind",
            "record_version",
            "retention_expires_on",
            "evidence_ref",
            "object_version_id",
            "outbox_status",
            "destination_kind",
            "destination_ref",
            "available_on",
            "expires_on",
        ):
            with self.subTest(required_column=required_column):
                self.assertRegex(
                    migration,
                    rf"(?im)^\s*{re.escape(required_column)}\s+",
                )

    def test_v001_scope_digest_replaces_the_oversized_scope_index(self) -> None:
        migration = (
            ROOT / "infra/adb/migrations/V001__aiops_control_state.sql"
        ).read_text(encoding="utf-8").lower()
        workflow_table = re.search(
            r"create table aiops_workflow_checkpoint \((.*?)\n\);",
            migration,
            re.S,
        )
        self.assertIsNotNone(workflow_table)
        workflow_ddl = workflow_table.group(1)

        self.assertRegex(
            workflow_ddl,
            r"(?m)^\s*scope_digest\s+char\(64 byte\) not null,",
        )
        self.assertIn("constraint workflow_scope_digest_ck", workflow_ddl)
        self.assertIn("regexp_like(scope_digest, '^[0-9a-f]{64}$', 'c')", workflow_ddl)
        self.assertRegex(
            workflow_ddl,
            r"constraint workflow_scope_digest_uq unique \(scope_digest\)",
        )
        self.assertNotIn("workflow_scope_uq", workflow_ddl)

        # AL32UTF8 permits four bytes per character. The former composite key
        # could therefore reach 7,156 bytes before index-entry overhead.
        legacy_scope_max_bytes = (255 + 255 + 255 + 512 + 512) * 4
        self.assertEqual(legacy_scope_max_bytes, 7_156)
        self.assertGreater(legacy_scope_max_bytes, 7_000)

        indexed_groups = re.findall(
            r"(?:primary key|unique)\s*\((.*?)\)",
            workflow_ddl,
            re.S,
        )
        indexed_groups.extend(
            re.findall(
                r"create index \w+\s+on aiops_workflow_checkpoint\s*\((.*?)\);",
                migration,
                re.S,
            )
        )
        readable_scope_columns = {
            "tenancy_id",
            "compartment_id",
            "producer",
            "resource_id",
            "event_id",
        }
        for indexed_group in indexed_groups:
            with self.subTest(indexed_group=indexed_group):
                indexed_columns = set(re.findall(r"\b\w+\b", indexed_group))
                self.assertFalse(readable_scope_columns & indexed_columns)

    def test_v001_idempotency_scope_is_owned_only_by_the_workflow_fk(self) -> None:
        migration = (
            ROOT / "infra/adb/migrations/V001__aiops_control_state.sql"
        ).read_text(encoding="utf-8").lower()
        idempotency_table = re.search(
            r"create table aiops_idempotency_record \((.*?)\n\);",
            migration,
            re.S,
        )
        self.assertIsNotNone(idempotency_table)
        idempotency_ddl = idempotency_table.group(1)

        for duplicated_scope_column in (
            "tenancy_id",
            "compartment_id",
            "producer",
        ):
            with self.subTest(duplicated_scope_column=duplicated_scope_column):
                self.assertNotRegex(
                    idempotency_ddl,
                    rf"(?m)^\s*{duplicated_scope_column}\s+",
                )
        self.assertIn("constraint idempotency_workflow_fk", idempotency_ddl)
        self.assertNotIn("idempotency_scope_expiry_ix", migration)
        self.assertRegex(
            migration,
            r"create index idempotency_workflow_expiry_ix\s+"
            r"on aiops_idempotency_record \(workflow_key, expires_on\);",
        )

    def test_v001_uses_typed_time_constraints_and_explicit_expiry(self) -> None:
        migration = (
            ROOT / "infra/adb/migrations/V001__aiops_control_state.sql"
        ).read_text(encoding="utf-8").lower()

        for forbidden_ddl in (
            r"(?m)^\s*create\s+user\b",
            r"(?m)^\s*alter\s+user\b",
            r"(?m)^\s*grant\b",
            r"(?m)^\s*create\s+(?:autonomous\s+)?database\b",
        ):
            with self.subTest(forbidden_ddl=forbidden_ddl):
                self.assertNotRegex(migration, forbidden_ddl)

        self.assertNotRegex(
            migration,
            r"(?m)^\s*ttl\s+",
            "expiry must be an explicit timestamp, not a TTL column",
        )
        self.assertGreaterEqual(
            migration.count("timestamp(6) with time zone"),
            20,
        )
        for expiry_column in (
            "checkpoint_expires_on",
            "expires_on",
            "retention_expires_on",
        ):
            with self.subTest(expiry_column=expiry_column):
                self.assertRegex(
                    migration,
                    rf"{expiry_column}\s+timestamp\(6\) with time zone",
                )
        self.assertIn("workflow_state_json is json", migration)
        self.assertIn("record_json is json", migration)
        self.assertIn("payload_json is json", migration)
        self.assertIn("primary key", migration)
        self.assertIn("foreign key", migration)
        self.assertIn("unique", migration)
        self.assertIn("check", migration)

    def test_v001_covers_lifecycle_records_and_delivery_boundaries(self) -> None:
        migration = (
            ROOT / "infra/adb/migrations/V001__aiops_control_state.sql"
        ).read_text(encoding="utf-8").lower()

        expected_workflow_statuses = (
            "received",
            "enriching",
            "detected",
            "planned",
            "evaluated",
            "pending_approval",
            "approved",
            "executing",
            "verifying",
            "resolved",
            "rejected",
            "escalated",
            "failed",
            "dead_lettered",
        )
        workflow_status_check = re.search(
            r"constraint workflow_status_ck check \(\s*"
            r"workflow_status in \((.*?)\)\s*\)",
            migration,
            re.S,
        )
        self.assertIsNotNone(workflow_status_check)
        actual_workflow_statuses = tuple(
            re.findall(r"'([a-z_]+)'", workflow_status_check.group(1))
        )
        self.assertEqual(actual_workflow_statuses, expected_workflow_statuses)

        policy_version_check = re.search(
            r"constraint workflow_policy_version_ck check \((.*?)\n\s{4}\),",
            migration,
            re.S,
        )
        self.assertIsNotNone(policy_version_check)
        self.assertNotIn("awaiting_approval", policy_version_check.group(1))
        self.assertNotIn("completed", policy_version_check.group(1))

        for record_kind in (
            "incident",
            "diagnosis",
            "plan",
            "policy",
            "decision",
            "approval",
            "action",
            "verification",
            "report",
        ):
            with self.subTest(record_kind=record_kind):
                self.assertIn(f"'{record_kind}'", migration)

        self.assertRegex(
            migration,
            r"policy_version\s+varchar2\(128 char\),",
            "policy_version must be nullable before policy evaluation",
        )
        self.assertIn("constraint workflow_policy_version_ck", migration)
        self.assertIn("constraint control_record_workflow_ck", migration)
        self.assertIn(
            "workflow_key is not null or record_kind = 'policy'",
            migration,
        )
        control_table = re.search(
            r"create table aiops_control_record_version \((.*?)\n\);",
            migration,
            re.S,
        )
        self.assertIsNotNone(control_table)
        self.assertRegex(
            control_table.group(1),
            r"workflow_key\s+varchar2\(512 char\),",
        )
        self.assertIn("object_name               varchar2(1024 byte)", migration)
        self.assertIn("constraint outbox_destination_ck", migration)
        for destination_kind in (
            "queue",
            "streaming",
            "log_analytics",
            "notification",
        ):
            with self.subTest(destination_kind=destination_kind):
                self.assertIn(f"'{destination_kind}'", migration)
        self.assertIn("never evidence bytes", migration)

        identifiers = re.findall(
            r"(?im)^\s*(?:constraint|create index)\s+(\w+)",
            migration,
        )
        self.assertTrue(identifiers)
        for identifier in identifiers:
            with self.subTest(identifier=identifier):
                self.assertLessEqual(len(identifier.encode("ascii")), 30)
                self.assertEqual(identifier, identifier.lower())
                self.assertNotRegex(identifier, r"^(?:awcp|air|arm|aprv|aem|ato)_")

    def test_adb_readme_declares_scope_and_oracle_execution_gates(self) -> None:
        readme = (ROOT / "infra/adb/README.md").read_text(encoding="utf-8").lower()

        self.assertIn("state.derive_scope_digest(scope)", readme)
        self.assertIn("four-byte big-endian byte length", readme)
        self.assertIn("pending_approval", readme)
        self.assertIn("isolated target-version", readme)
        self.assertIn("al32utf8", readme)
        self.assertIn("supported database block size", readme)
        self.assertIn("static contract tests are not oracle ddl execution", readme)

    def test_environment_template_keeps_live_adapters_target_only(self) -> None:
        template = (ROOT / "env.template").read_text(encoding="utf-8")
        self.assertIn("OCI_AI_OPS_WORKFLOW_ADB_ID=", template)
        self.assertIn("OCI_AI_OPS_WORKFLOW_SCHEMA=AIOPS_CONTROL", template)
        self.assertIn("OCI_AI_OPS_EVIDENCE_BUCKET_NAME=", template)
        self.assertIn("OCI_AI_OPS_LOG_ANALYTICS_NAMESPACE=", template)
        self.assertIn("not a transactional state store", template)
        self.assertNotRegex(template, r"(?im)^.*(?:password|wallet).*=")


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
        self.assertFalse(
            self.function._production_adapters_available(
                durable_backend=_TerminalOnlyWorkflowBackend(),
                scope_provider=authenticated_scope_provider,
            ),
            "a terminal-only backend is incomplete for governed approval",
        )
        try:
            available = self.function._production_adapters_available(
                durable_backend=backend,
                scope_provider=authenticated_scope_provider,
            )
        except TypeError as exc:
            self.fail(f"production adapter seam lacks explicit injected dependencies: {exc}")
        # True here means only that the injected test doubles satisfy the
        # readiness shape; it is not evidence that a live adapter exists.
        self.assertTrue(available)


if __name__ == "__main__":
    unittest.main()
