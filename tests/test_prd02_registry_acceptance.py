"""Acceptance RED tests for PRD02 source bindings and five-minute scheduling."""

from __future__ import annotations

import dataclasses
import unittest

from oci_aiops_demo import log_intelligence_contracts as contracts
from oci_aiops_demo.scheduled_detection_rules import ScheduledDetectionRule


EXPECTED_HEALTH_CHECKS = (
    "logCollectionUploadDataSize",
    "logCollectionUploadFailureCount",
    "scheduledTaskStatus",
    "parserDrift",
    "sourceFreshness",
)

# These are versioned local policy identifiers. They lock the PRD02 contract;
# they do not assert that an OCI tenancy has deployed matching resources.
EXPECTED_BINDINGS = {
    "ASMDBAlertLogSource": (
        "oracle-asm-alert", "1.2.0", "mask-asm-alert", "1.1.0",
        "oracle-asm-alert", "alert-30d", 300,
    ),
    "ASMDBTraceLogSource": (
        "oracle-asm-trace", "1.2.0", "mask-asm-trace", "1.1.0",
        "oracle-asm-trace", "trace-14d", 900,
    ),
    "CRSAlertLogSource": (
        "oracle-crs-alert", "1.1.0", "mask-crs-alert", "1.1.0",
        "oracle-crs-alert", "alert-30d", 300,
    ),
    "CRSDLogSource": (
        "oracle-crsd", "1.1.0", "mask-crsd", "1.1.0",
        "oracle-crsd", "trace-14d", 900,
    ),
    "CRSDiskmonLogSource": (
        "oracle-crs-diskmon", "1.1.0", "mask-crs-diskmon", "1.1.0",
        "oracle-crs-diskmon", "trace-14d", 900,
    ),
    "DBAlertLogSource": (
        "oracle-db-alert", "1.2.0", "mask-db-alert", "1.1.0",
        "oracle-db-alert", "alert-30d", 300,
    ),
    "DBAttentionLogSource": (
        "oracle-db-attention", "1.1.0", "mask-db-attention", "1.1.0",
        "oracle-db-attention", "alert-30d", 300,
    ),
    "DBIncidentDumpSource": (
        "oracle-db-incident-dump", "1.0.0", "mask-db-incident", "1.0.0",
        "oracle-db-incident-dump", "dump-7d", 1800,
    ),
    "DBTraceLogSource": (
        "oracle-db-trace", "1.2.0", "mask-db-trace", "1.1.0",
        "oracle-db-trace", "trace-14d", 900,
    ),
    "LinuxExadataCellAlertlogSource": (
        "oracle-linux-cell-alert", "1.0.0", "mask-linux-cell-alert", "1.0.0",
        "oracle-linux-cell-alert", "alert-30d", 300,
    ),
    "LinuxExadataMSTracelogSource": (
        "oracle-linux-ms-trace", "1.0.0", "mask-linux-ms-trace", "1.0.0",
        "oracle-linux-ms-trace", "trace-14d", 900,
    ),
    "LinuxExadataMSlogSource": (
        "oracle-linux-ms", "1.0.0", "mask-linux-ms", "1.0.0",
        "oracle-linux-ms", "alert-30d", 300,
    ),
    "TNSAlertLogSource": (
        "oracle-tns-alert", "1.2.0", "mask-tns-alert", "1.1.0",
        "oracle-tns-alert", "alert-30d", 300,
    ),
    "TNSTraceLogSource": (
        "oracle-tns-trace", "1.2.0", "mask-tns-trace", "1.1.0",
        "oracle-tns-trace", "trace-14d", 900,
    ),
}


def _default_source_bindings():
    """Resolve the public default source-binding registry API."""
    for name in ("default_source_bindings", "default_exadb_d_source_bindings"):
        registry = getattr(contracts, name, None)
        if callable(registry):
            return registry()
    raise AssertionError(
        "PRD02 requires a public default_source_bindings() registry API"
    )


class Prd02SourceRegistryAcceptanceTests(unittest.TestCase):
    def test_default_registry_binds_exactly_every_oracle_source_once(self) -> None:
        registry = _default_source_bindings()
        self.assertIsInstance(registry, (tuple, list))
        self.assertEqual(len(registry), len(contracts.ORACLE_DEFINED_SOURCE_IDS))

        source_ids = [binding.source_id for binding in registry]
        self.assertEqual(set(source_ids), set(contracts.ORACLE_DEFINED_SOURCE_IDS))
        self.assertEqual(len(source_ids), len(set(source_ids)))
        self.assertTrue(all(isinstance(binding, contracts.SourceBinding) for binding in registry))

    def test_default_registry_bindings_are_immutable_and_operationally_complete(self) -> None:
        registry = _default_source_bindings()
        self.assertEqual(set(EXPECTED_BINDINGS), set(contracts.ORACLE_DEFINED_SOURCE_IDS))
        for binding in registry:
            with self.subTest(source_id=binding.source_id):
                self.assertTrue(dataclasses.is_dataclass(binding))
                self.assertTrue(getattr(type(binding), "__dataclass_params__").frozen)
                for field in (
                    "parser_id",
                    "parser_version",
                    "mask_policy_id",
                    "mask_policy_version",
                    "log_group",
                    "retention_policy",
                ):
                    self.assertIsInstance(getattr(binding, field), str)
                    self.assertTrue(getattr(binding, field).strip())
                self.assertIsInstance(binding.expected_freshness_seconds, int)
                self.assertNotIsInstance(binding.expected_freshness_seconds, bool)
                self.assertGreater(binding.expected_freshness_seconds, 0)
                self.assertIsInstance(binding.collection_health_checks, tuple)
                actual = (
                    binding.parser_id,
                    binding.parser_version,
                    binding.mask_policy_id,
                    binding.mask_policy_version,
                    binding.log_group,
                    binding.retention_policy,
                    binding.expected_freshness_seconds,
                )
                self.assertEqual(actual, EXPECTED_BINDINGS[binding.source_id])
                self.assertEqual(
                    binding.collection_health_checks,
                    EXPECTED_HEALTH_CHECKS,
                )

    def test_scheduled_rules_require_exactly_five_minutes_and_reject_bool(self) -> None:
        base = {
            "id": "prd02-rule",
            "version": "1.0",
            "kind": "absence",
            "lateArrivalAllowanceSeconds": 60,
            "overlapSeconds": 60,
            "threshold": 1,
        }
        accepted = ScheduledDetectionRule.from_dict({**base, "frequencySeconds": 300})
        self.assertEqual(accepted.frequency_seconds, 300)
        for frequency in (True, 600, 900):
            with self.subTest(frequency=frequency):
                with self.assertRaises(ValueError):
                    ScheduledDetectionRule.from_dict({**base, "frequencySeconds": frequency})
        with self.assertRaisesRegex(ValueError, "overlap must be positive"):
            ScheduledDetectionRule.from_dict(
                {
                    **base,
                    "frequencySeconds": 300,
                    "overlapSeconds": 0,
                }
            )


if __name__ == "__main__":
    unittest.main()
