"""RED contracts for PRD02-T01 ExaDB-D coverage and source metadata."""

from __future__ import annotations

import unittest

from oci_aiops_demo.log_intelligence_contracts import (
    ORACLE_DEFINED_SOURCE_IDS,
    CoverageRecord,
    NonDefinedSource,
    SourceBinding,
    SourceEntityAssociation,
    default_exadb_d_coverage,
)


class LogIntelligenceContractTests(unittest.TestCase):
    def test_default_coverage_has_all_required_surfaces_and_safe_cell_default(self) -> None:
        registry = default_exadb_d_coverage()
        self.assertIn("Exadata cell raw log files", {item.surface for item in registry})
        cell_raw = next(item for item in registry if item.surface == "Exadata cell raw log files")
        self.assertEqual(cell_raw.classification, "unavailable")
        self.assertTrue(cell_raw.reason)
        self.assertTrue(cell_raw.validated_at.endswith("Z"))

    def test_coverage_requires_closed_classification_reason_and_timezone_timestamp(self) -> None:
        base = {
            "surface": "Database alert logs",
            "classification": "directly collectible",
            "reason": "Validated VM guest source-entity association.",
            "validatedAt": "2026-07-21T12:00:00Z",
        }
        self.assertEqual(CoverageRecord.from_dict(base).surface, base["surface"])
        for field, value in (
            ("classification", "supported"),
            ("reason", ""),
            ("validatedAt", "2026-07-21T12:00:00"),
        ):
            candidate = dict(base)
            candidate[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    CoverageRecord.from_dict(candidate)

    def test_cell_raw_logs_cannot_be_inferred_from_exacli(self) -> None:
        with self.assertRaises(ValueError):
            CoverageRecord.from_dict(
                {
                    "surface": "Exadata cell raw log files",
                    "classification": "ExaCLI-derived",
                    "reason": "ExaCLI works",
                    "validatedAt": "2026-07-21T12:00:00Z",
                }
            )

    def test_association_preserves_exadata_scope_dimensions(self) -> None:
        association = SourceEntityAssociation.from_dict(
            {
                "sourceIdOrName": "DBAlertLogSource",
                "entityId": "entity-placeholder",
                "entityType": "database",
                "vmCluster": "cluster-placeholder",
                "vm": "vm-placeholder",
                "database": "database-placeholder",
                "component": "database",
                "deployment": "deployment-placeholder",
                "region": "us-phoenix-1",
                "compartment": "compartment-placeholder",
                "availability": "available",
            }
        )
        self.assertEqual(association.database, "database-placeholder")
        with self.assertRaises(ValueError):
            SourceEntityAssociation.from_dict({"sourceIdOrName": "DBAlertLogSource"})

    def test_exact_oracle_source_registry_and_complete_policy_bindings(self) -> None:
        self.assertEqual(len(ORACLE_DEFINED_SOURCE_IDS), 14)
        binding = SourceBinding.from_dict(
            {
                "sourceId": "DBAlertLogSource",
                "parserId": "oracle-db-alert",
                "parserVersion": "1.0",
                "maskPolicyId": "database-secrets",
                "maskPolicyVersion": "1.0",
                "logGroup": "production-database",
                "retentionPolicy": "90d",
                "expectedFreshnessSeconds": 300,
                "collectionHealthChecks": ["upload_size", "upload_failures"],
            }
        )
        self.assertEqual(binding.source_id, "DBAlertLogSource")
        for field, value in (("sourceId", "DBAlertSource"), ("parserVersion", ""), ("expectedFreshnessSeconds", 0)):
            candidate = binding.to_dict()
            candidate[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    SourceBinding.from_dict(candidate)

    def test_non_defined_families_require_documented_mode_and_reject_fabricated_ids(self) -> None:
        item = NonDefinedSource.from_dict(
            {"family": "Data Guard", "evidenceMode": "query", "documentedName": "v$dataguard_stats"}
        )
        self.assertEqual(item.evidence_mode, "query")
        for candidate in (
            {"family": "Linux syslog", "evidenceMode": "direct", "documentedName": "syslog"},
            {"family": "Health Monitor", "evidenceMode": "query", "documentedName": "HealthMonitorSource"},
        ):
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    NonDefinedSource.from_dict(candidate)


if __name__ == "__main__":
    unittest.main()
