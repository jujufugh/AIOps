"""RED contracts for PRD01 database topology and capability policy.

These tests intentionally exercise only the public policy surface that the
missing ``oci_aiops_demo.database_capabilities`` module must provide.  The
fixtures contain no live OCI identifiers or credentials.
"""

from __future__ import annotations

import unittest

from oci_aiops_demo.database_capabilities import (
    BASIC_METRICS,
    FULL_METRICS,
    OPS_INSIGHTS_METRICS,
    capability_matrix,
    can_trigger_immediate_outage,
    metric_catalog,
    resolve_topology,
)


EXADATA_TOPOLOGY_LEVELS = (
    "databaseService",
    "cdb",
    "pdb",
    "racDatabase",
    "instances",
    "hosts",
    "vmCluster",
    "exadata",
    "cells",
)

BASIC_METRIC_NAMES = {
    "MonitoringStatus",
    "CpuUtilization",
    "CurrentLogons",
    "ExecuteCount",
    "ParseCount",
    "StorageAllocated",
    "StorageUsed",
    "StorageUtilization",
    "TransactionCount",
    "UserCalls",
    "OcpusAllocated",
    "EcpusAllocated",
}

FULL_METRIC_NAMES = {
    "DBTime",
    "CPUTime",
    "WaitTime",
    "BlockingSessions",
    "Sessions",
    "Processes",
    "ProcessLimitUtilization",
    "SessionLimitUtilization",
    "MemoryUsage",
    "IOPS",
    "IOThroughput",
    "LogicalBlocksRead",
    "FRAUtilization",
    "FRASpaceLimit",
    "UsedFRASpace",
    "ReclaimableFRA",
    "NonReclaimableFRA",
    "ApplyLag",
    "TransportLag",
    "RedoApplyRate",
    "RedoGenerationRate",
    "EstimatedFailoverTime",
    "RACGCReceiveTime",
    "RACGCReceiveBlocks",
    "InterconnectTraffic",
    "BackupStatus",
    "RecoveryWindow",
    "TablespaceUtilization",
    "ObjectCount",
    "JobFailures",
}

OPS_INSIGHTS_NAMES = {
    "DaysToReachHighUtilization",
    "DaysToReachLowUtilization",
    "ExadataCpu",
    "ExadataStorage",
    "ExadataMemory",
    "ExadataIops",
    "ExadataThroughput",
    "DataFlowDelayInHrs",
    "MetricCollectionErrors",
    "CpuCapacity",
    "StorageCapacity",
    "MemoryCapacity",
    "IoCapacity",
}


def exadb_d_fixture() -> dict[str, object]:
    return {
        "provider": {"service": "ExaDB-D", "databaseVersion": "19c", "edition": "EE"},
        "topology": {
            "databaseService": {"state": "available"},
            "cdb": [{"state": "available"}],
            "pdb": [{"state": "available"}],
            "racDatabase": {"state": "available"},
            "instances": [{"state": "available"}],
            "hosts": [{"state": "available"}],
            "vmCluster": {"state": "available"},
            "exadata": {"state": "available"},
            "cells": [{"state": "available"}],
        },
    }


class DatabaseTopologyCapabilityTests(unittest.TestCase):
    def test_capability_policy_defaults_to_deny_and_rejects_unknown_profile_values(self) -> None:
        # A policy must never infer entitlement from an omitted or malformed profile.
        for profile in ({}, {"dbmTier": "mystery"}, {"dbmTier": None}, {"dbmTier": "FULL", "databaseVersion": "garbage"}):
            with self.subTest(profile=profile):
                capabilities = capability_matrix(profile)
                self.assertNotEqual(capabilities["full"]["DBTime"]["state"], "available")
                self.assertIn(capabilities["pdb"]["state"], {"unsupported", "not_entitled", "unavailable"})

    def test_standard_edition_variants_are_never_treated_as_enterprise(self) -> None:
        for edition in ("SE", "SE2", "Standard", "Standard Edition", "standard_edition"):
            with self.subTest(edition=edition):
                matrix = capability_matrix({"dbmTier": "full", "edition": edition})
                self.assertNotEqual(matrix["Performance Hub"]["state"], "available")
                self.assertNotEqual(matrix["AWR Explorer"]["state"], "available")

    def test_full_database_versions_parse_major_version_and_gate_pdb(self) -> None:
        for version in ("19", "19.3", "19c", "21.11.0.0.0", "23ai"):
            with self.subTest(version=version):
                self.assertEqual(
                    capability_matrix(
                        {
                            "dbmTier": "full",
                            "databaseVersion": version,
                            "edition": "EE",
                            "targetType": "PDB",
                            "associatedCdb": {
                                "dbmTier": "full",
                                "databaseVersion": "19c",
                                "edition": "EE",
                            },
                        }
                    )["pdb"]["state"],
                    "available",
                )
        for version in ("18.12.0", "12.2", "unknown"):
            with self.subTest(version=version):
                self.assertNotEqual(capability_matrix({"dbmTier": "full", "databaseVersion": version, "edition": "EE", "targetType": "PDB"})["pdb"]["state"], "available")

    def test_cdb_full_and_target_version_gates_are_explicit(self) -> None:
        cdb = capability_matrix({"dbmTier": "full", "databaseVersion": "19c", "edition": "EE", "targetType": "CDB", "containerType": "CDB", "cdbMode": "Full"})
        self.assertIn("cdb", cdb)
        self.assertEqual(cdb["cdb"]["state"], "available")
        for target, version in (("PDB", "18c"), ("PDB", "19c"), ("CDB", "18c")):
            with self.subTest(target=target, version=version):
                matrix = capability_matrix({"dbmTier": "full", "databaseVersion": version, "edition": "EE", "targetType": target, "awrLicensed": True, "addmLicensed": True, **({"associatedCdb": {"dbmTier": "full", "databaseVersion": "19c", "edition": "EE"}} if target == "PDB" else {})})
                if target == "PDB" and version == "19c":
                    self.assertEqual(matrix["pdb"]["state"], "available")
                else:
                    self.assertNotEqual(matrix["pdb"]["state"], "available")

    def test_awr_and_addm_require_explicit_license_and_supported_version(self) -> None:
        for license_key in ("awrLicensed", "addmLicensed"):
            with self.subTest(license_key=license_key):
                matrix = capability_matrix({"dbmTier": "full", "databaseVersion": "18c", "edition": "EE", "targetType": "CDB", license_key: True})
                feature = "awr" if license_key.startswith("awr") else "addm"
                self.assertNotEqual(matrix[feature]["state"], "available")
    def test_exadb_d_resolves_complete_topology_chain(self) -> None:
        resolved = resolve_topology(exadb_d_fixture())

        self.assertEqual(set(resolved), set(EXADATA_TOPOLOGY_LEVELS))
        for level in EXADATA_TOPOLOGY_LEVELS:
            value = resolved[level]
            members = value if isinstance(value, list) else [value]
            self.assertTrue(members, level)
            self.assertTrue(all(member["state"] == "available" for member in members))

    def test_base_database_marks_unsupported_topology_without_healthy_state(self) -> None:
        profile = {
            "provider": {"service": "Base Database", "databaseVersion": "19c", "edition": "EE"},
            "topology": {"databaseService": {"state": "available"}},
        }

        resolved = resolve_topology(profile)

        for level in ("pdb", "racDatabase", "instances", "hosts", "vmCluster", "exadata", "cells"):
            value = resolved[level]
            members = value if isinstance(value, list) else [value]
            self.assertTrue(
                all(member["state"] in {"unsupported", "not_applicable", "unavailable"} for member in members),
                level,
            )
            self.assertNotIn("healthy", {member.get("health") for member in members})

    def test_basic_exposes_exact_named_metrics_and_full_is_explicitly_unavailable(self) -> None:
        capabilities = capability_matrix({"dbmTier": "basic"})

        self.assertEqual(set(BASIC_METRICS), BASIC_METRIC_NAMES)
        self.assertEqual(set(capabilities["basic"]["metrics"]), BASIC_METRIC_NAMES)
        for name in FULL_METRIC_NAMES:
            self.assertIn(capabilities["full"][name]["state"], {"unsupported", "not_entitled", "unavailable"})

    def test_omitted_edition_target_and_cdb_mode_default_to_deny(self) -> None:
        omitted_edition = capability_matrix({"dbmTier": "full", "databaseVersion": "19c", "targetType": "PDB"})
        self.assertNotEqual(omitted_edition["full"]["DBTime"]["state"], "available")

        omitted_target = capability_matrix({"dbmTier": "full", "databaseVersion": "19c", "edition": "EE"})
        self.assertNotEqual(omitted_target["pdb"]["state"], "available")
        self.assertNotEqual(omitted_target["awr"]["state"], "available")

        omitted_cdb_mode = capability_matrix({"dbmTier": "full", "databaseVersion": "19c", "edition": "EE", "targetType": "CDB"})
        self.assertNotEqual(omitted_cdb_mode["cdb"]["state"], "available")

    def test_full_uses_database_namespace_and_contains_full_catalog(self) -> None:
        capabilities = capability_matrix({"dbmTier": "full"})
        catalog = metric_catalog("full")

        self.assertEqual(capabilities["full"]["namespace"], "oracle_oci_database")
        self.assertTrue(FULL_METRIC_NAMES.issubset(set(FULL_METRICS)))
        self.assertTrue(FULL_METRIC_NAMES.issubset(set(catalog)))
        for name in FULL_METRIC_NAMES:
            self.assertEqual(catalog[name]["source"], "oracle_oci_database")
            self.assertTrue({"entity", "unit", "freshness"}.issubset(catalog[name]))

    def test_entitlement_gates_cover_pdb_standard_edition_awr_and_addm(self) -> None:
        self.assertEqual(
            capability_matrix({"dbmTier": "full", "databaseVersion": "18c", "edition": "EE", "targetType": "PDB"})["pdb"]["state"],
            "unsupported",
        )
        self.assertEqual(
            capability_matrix({"dbmTier": "basic", "databaseVersion": "19c"})["pdb"]["state"],
            "not_entitled",
        )

        standard = capability_matrix({"dbmTier": "full", "edition": "SE"})
        for feature in ("Performance Hub", "Alert Logs", "AWR Explorer"):
            self.assertEqual(standard[feature]["state"], "unavailable")

        gated = capability_matrix({"dbmTier": "full", "databaseVersion": "19c", "edition": "EE", "targetType": "CDB", "awrLicensed": False, "addmLicensed": False})
        self.assertIn(gated["awr"]["state"], {"unsupported", "not_entitled", "unavailable"})
        self.assertIn(gated["addm"]["state"], {"unsupported", "not_entitled", "unavailable"})

    def test_ops_insights_and_sql_insights_are_historical_not_outage_triggers(self) -> None:
        self.assertTrue(OPS_INSIGHTS_NAMES.issubset(set(OPS_INSIGHTS_METRICS)))
        sql = capability_matrix({"opsInsights": True, "sqlInsights": True})["sqlInsights"]

        self.assertEqual(sql["collectionIntervalMinutes"], 30)
        self.assertEqual(sql["presentation"], "daily")
        self.assertEqual(sql["evidenceClass"], "historical")
        self.assertFalse(can_trigger_immediate_outage("SQL Insights"))
        self.assertFalse(can_trigger_immediate_outage("Ops Insights forecast"))


if __name__ == "__main__":
    unittest.main()
