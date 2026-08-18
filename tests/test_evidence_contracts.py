"""RED tests for the PRD01 evidence contract public API.

These fixtures intentionally contain placeholders only; they do not include
secrets, raw log content, or live OCI identifiers.
"""

from __future__ import annotations

from copy import deepcopy
import unittest

from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile, EvidenceBundle


class EvidenceContractTests(unittest.TestCase):
    def complete_profile(self) -> dict[str, object]:
        return {
            "schemaVersion": "1.0",
            "profileId": "dbtp/us-phoenix-1/profile-placeholder",
            "region": "us-phoenix-1",
            "tenancyId": "tenancy-placeholder",
            "resource": {
                "ocid": "resource-placeholder",
                "type": "database",
                "compartmentId": "compartment-placeholder",
            },
            "provider": {
                "service": "database-service",
                "databaseVersion": "19c",
                "edition": "EE",
            },
            "topology": {
                "databaseService": {"ocid": "service-placeholder", "state": "available"},
                "cdb": [{"ocid": "cdb-placeholder", "state": "available"}],
                "pdb": [{"ocid": "pdb-placeholder", "state": "available"}],
                "racDatabase": {"ocid": "rac-placeholder", "state": "available"},
                "instances": [{"ocid": "instance-placeholder", "state": "available"}],
                "hosts": [{"ocid": "host-placeholder", "state": "available"}],
                "vmCluster": {"ocid": "vm-placeholder", "state": "available"},
                "exadata": {"ocid": "exadata-placeholder", "state": "available"},
                "cells": [{"ocid": "cell-placeholder", "state": "available"}],
            },
            "ownership": {"team": "database-sre", "service": "orders", "tags": {}},
            "serviceObjectives": {"availability": 0.999, "stabilizationSeconds": 300},
            "capabilities": {
                "dbmTier": "full",
                "opsInsights": {"enabled": True, "sqlInsights": True},
                "awr": {"enabled": True, "retentionMonths": 25},
                "addm": {"enabled": False, "reason": "not-enabled"},
                "logAnalytics": {"sources": []},
            },
            "freshnessPolicy": {
                "dbmStaleAfterSeconds": 900,
                "opsInsightsStaleAfterSeconds": 172800,
            },
        }

    def complete_bundle(self) -> dict[str, object]:
        return {
            "schemaVersion": "1.0",
            "bundleId": "eb/incident-placeholder/1",
            "incidentId": "incident-placeholder",
            "correlationId": "correlation-placeholder",
            "profileRef": "dbtp/us-phoenix-1/profile-placeholder",
            "profileDigest": "sha256:profile-digest-placeholder",
            "provenance": {
                "collector": "collector-placeholder",
                "runId": "run-placeholder",
                "region": "us-phoenix-1",
                "target": "profile-placeholder",
                "compartmentId": "compartment-placeholder",
                "tenancyId": "tenancy-placeholder",
                "profileDigest": "sha256:profile-digest-placeholder",
                "source": "dbm",
            },
            "sourcePrecedence": ["dbm", "database-events", "log-analytics"],
            "evidence": [
                {
                    "source": "dbm",
                    "entityRef": "entity-placeholder",
                    "metricOrQuery": "DBTime",
                    "value": 12.4,
                    "unit": "seconds",
                    "observedAt": "2026-07-17T12:00:00Z",
                    "collectedAt": "2026-07-17T12:00:18Z",
                    "ingestedAt": "2026-07-17T12:00:23Z",
                    "availableAt": "2026-07-17T12:00:25Z",
                    "freshness": "fresh",
                    "capability": "full",
                    "rawEvidenceRef": "object://evidence/sha256:" + "0" * 64,
                }
            ],
            "retention": {"expiresAt": "2026-10-15T12:00:00Z"},
            "assessment": {"state": "actionable", "conflicts": []},
        }

    def test_complete_region_scoped_database_target_profile_is_accepted(self) -> None:
        profile = DatabaseTargetProfile.from_dict(self.complete_profile())
        self.assertEqual(profile.schema_version, "1.0")

    def test_database_target_profile_rejects_missing_required_fields(self) -> None:
        for field_path in (
            ("region",),
            ("ownership",),
            ("capabilities", "dbmTier"),
            ("freshnessPolicy",),
        ):
            payload = deepcopy(self.complete_profile())
            current: dict[str, object] = payload
            for key in field_path[:-1]:
                current = current[key]  # type: ignore[assignment]
            current.pop(field_path[-1], None)
            with self.subTest(field=".".join(field_path)):
                with self.assertRaises(ValueError):
                    DatabaseTargetProfile.from_dict(payload)

    def test_database_target_profile_rejects_cross_region_aggregation(self) -> None:
        payload = self.complete_profile()
        payload["aggregation"] = {
            "scope": "cross-region",
            "regions": ["us-phoenix-1", "us-ashburn-1"],
        }
        with self.assertRaises(ValueError):
            DatabaseTargetProfile.from_dict(payload)

    def test_database_target_profile_rejects_unsupported_major_schema(self) -> None:
        payload = self.complete_profile()
        payload["schemaVersion"] = "2.0"
        with self.assertRaises(ValueError):
            DatabaseTargetProfile.from_dict(payload)

    def test_complete_evidence_bundle_with_provenance_and_raw_reference_is_accepted(self) -> None:
        bundle = EvidenceBundle.from_dict(self.complete_bundle())
        self.assertEqual(bundle.schema_version, "1.0")

    def test_evidence_bundle_rejects_raw_log_body(self) -> None:
        payload = self.complete_bundle()
        evidence = payload["evidence"][0]  # type: ignore[index]
        evidence["rawLogBody"] = "<forbidden-redacted-body>"  # type: ignore[index]
        with self.assertRaises(ValueError):
            EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_raw_sql_logs_traces_diagnostics_and_secrets_anywhere(self) -> None:
        hostile = (
            {"body": "SELECT * FROM users"},
            {"message": "ORA-00600 diagnostic text"},
            {"content": "raw trace content"},
            {"payload": {"raw": "secret-token"}},
            {"provenance": {"nested": {"diagnostic": "stack trace"}}},
            {"assessment": {"unknown": {"log": "raw log line"}}},
        )
        for fragment in hostile:
            payload = self.complete_bundle()
            if "provenance" in fragment:
                payload["provenance"]["unknownNested"] = fragment["provenance"]  # type: ignore[index]
            elif "assessment" in fragment:
                payload["assessment"]["unknownNested"] = fragment["assessment"]  # type: ignore[index]
            else:
                payload["evidence"][0]["nested"] = fragment  # type: ignore[index]
            with self.subTest(fragment=fragment):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_nested_compound_secret_field_names(self) -> None:
        """Secret-bearing field names must be rejected at every recursive depth."""
        secret_field_names = (
            "accessToken",
            "apiKey",
            "authorizationHeader",
            "sessionCookie",
            "credentialBlob",
            "privateKey",
        )
        # Unknown/additive fields are allowed structurally, but must not become
        # a covert channel for credentials in any bundle section.
        for section in ("provenance", "evidence", "assessment"):
            for field_name in secret_field_names:
                payload = self.complete_bundle()
                nested_secret = {"level1": {"level2": {field_name: "secret-placeholder"}}}
                if section == "evidence":
                    payload["evidence"][0]["nested"] = nested_secret  # type: ignore[index]
                else:
                    payload[section]["nested"] = nested_secret  # type: ignore[index]
                with self.subTest(section=section, field_name=field_name):
                    with self.assertRaises(ValueError):
                        EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_unsafe_or_mutable_raw_references(self) -> None:
        for reference in (
            "http://example.invalid/evidence",
            "ftp://example.invalid/evidence",
            "object://user:password@example.invalid/evidence",
            "object://evidence/path?download=1",
            "object://evidence/path#latest",
            "file:///tmp/evidence",
            "data:text/plain,secret",
            "object://evidence/path",
        ):
            payload = self.complete_bundle()
            payload["evidence"][0]["rawEvidenceRef"] = reference  # type: ignore[index]
            with self.subTest(reference=reference):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

        payload = self.complete_bundle()
        payload["evidence"][0]["rawEvidenceRef"] = "object://evidence/sha256:" + "0" * 64  # type: ignore[index]
        self.assertEqual(EvidenceBundle.from_dict(payload).schema_version, "1.0")

        for digest in ("0" * 16, "0" * 32, "0" * 63, "0" * 65, "A" * 64):
            payload = self.complete_bundle()
            payload["evidence"][0]["rawEvidenceRef"] = "object://evidence/sha256:" + digest  # type: ignore[index]
            with self.subTest(digest_length=len(digest), digest=digest):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

    def test_target_and_temporal_semantics_are_validated(self) -> None:
        for region in ("", "not-a-region", "us-phoenix-1/../us-ashburn-1"):
            payload = self.complete_profile()
            payload["region"] = region
            with self.subTest(region=region):
                with self.assertRaises(ValueError):
                    DatabaseTargetProfile.from_dict(payload)

        payload = self.complete_profile()
        payload["resource"] = {"type": "database"}
        with self.assertRaises(ValueError):
            DatabaseTargetProfile.from_dict(payload)

        for timestamp in ("2026-07-17T11:59:00Z", "not-a-timestamp", "2026-07-18T00:00:00Z"):
            bundle = self.complete_bundle()
            bundle["evidence"][0]["collectedAt"] = timestamp  # type: ignore[index]
            bundle["retention"]["expiresAt"] = "2026-07-17T00:00:00Z"  # type: ignore[index]
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(bundle)

    def test_evidence_bundle_rejects_missing_observed_or_collected_timestamp(self) -> None:
        for timestamp in ("observedAt", "collectedAt"):
            payload = self.complete_bundle()
            evidence = payload["evidence"][0]  # type: ignore[index]
            evidence.pop(timestamp, None)  # type: ignore[union-attr]
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_requires_complete_monotonic_timestamp_chain(self) -> None:
        """Evidence must expose all four lifecycle timestamps in order."""
        for timestamp in ("ingestedAt", "availableAt"):
            payload = self.complete_bundle()
            payload["evidence"][0].pop(timestamp, None)  # type: ignore[index]
            with self.subTest(missing=timestamp):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

        for field, value in (
            ("ingestedAt", "2026-07-17T12:00:10Z"),
            ("availableAt", "2026-07-17T12:00:20Z"),
        ):
            payload = self.complete_bundle()
            payload["evidence"][0][field] = value  # type: ignore[index]
            with self.subTest(order=field):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_placeholder_raw_reference(self) -> None:
        payload = self.complete_bundle()
        payload["evidence"][0]["rawEvidenceRef"] = "object://evidence/reference-placeholder"  # type: ignore[index]
        with self.assertRaises(ValueError):
            EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_sensitive_values_in_permitted_fields(self) -> None:
        for field, value in (
            ("metricOrQuery", "SELECT password FROM users"),
            ("entityRef", "ocid1.user.secret-token-placeholder"),
            ("unit", "Bearer secret-token-placeholder"),
        ):
            payload = self.complete_bundle()
            payload["evidence"][0][field] = value  # type: ignore[index]
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

    def test_evidence_bundle_rejects_secret_strings_in_arbitrary_additive_fields(self) -> None:
        hostile_payloads = (
            {"bundleNote": "Authorization: Bearer TOP-SECRET-TOKEN"},
            {"evidence": [{"note": "password=SuperSecret123"}]},
            {"assessment": {"nested": {"message": "raw trace content"}}},
            {"sourcePrecedence": ["dbm", "token=not-safe"]},
            {"retention": {"operatorNote": "secret: hidden-value"}},
            {"bundleNote": "jdbc:oracle:thin:app/SuperSecret@dbhost/service"},
            {"evidence": [{"note": "https://operator:password@support.example/evidence"}]},
            {"assessment": {"nested": {"message": "security-canary-value"}}},
        )
        for fragment in hostile_payloads:
            payload = self.complete_bundle()
            if "evidence" in fragment:
                payload["evidence"][0].update(fragment["evidence"][0])  # type: ignore[index]
            elif "assessment" in fragment:
                payload["assessment"].update(fragment["assessment"])  # type: ignore[index]
            elif "sourcePrecedence" in fragment:
                payload["sourcePrecedence"] = fragment["sourcePrecedence"]
            elif "retention" in fragment:
                payload["retention"].update(fragment["retention"])  # type: ignore[index]
            else:
                payload.update(fragment)
            with self.subTest(fragment=fragment):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(payload)

        benign = self.complete_bundle()
        benign["bundleNote"] = "Reviewed by database SRE"
        benign["evidence"][0]["note"] = "Listener availability evidence"  # type: ignore[index]
        benign["assessment"]["reviewState"] = "actionable"  # type: ignore[index]
        self.assertEqual(EvidenceBundle.from_dict(benign).schema_version, "1.0")

    def test_evidence_bundle_requires_complete_provenance_bindings(self) -> None:
        """A valid bundle binds collection provenance to its exact target profile."""
        bundle = EvidenceBundle.from_dict(self.complete_bundle())
        self.assertEqual(bundle.schema_version, "1.0")

        for missing in (
            "collector",
            "runId",
            "region",
            "target",
            "compartmentId",
            "tenancyId",
            "profileDigest",
        ):
            candidate = self.complete_bundle()
            candidate["provenance"].pop(missing, None)  # type: ignore[index]
            if missing == "profileDigest":
                candidate.pop("profileDigest", None)
            with self.subTest(missing=missing):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(candidate)

    def test_evidence_bundle_rejects_mismatched_provenance_bindings(self) -> None:
        """Every provenance binding must remain consistent with the bundle profile."""
        for field, replacement in (
            ("region", "us-ashburn-1"),
            ("target", "other-target"),
            ("profileDigest", "sha256:other-profile-digest"),
        ):
            candidate = self.complete_bundle()
            candidate["provenance"][field] = replacement  # type: ignore[index]
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    EvidenceBundle.from_dict(candidate)

        candidate = self.complete_bundle()
        candidate["profileDigest"] = "sha256:other-profile-digest"
        with self.assertRaises(ValueError):
            EvidenceBundle.from_dict(candidate)

    def test_evidence_bundle_rejects_unsupported_major_schema(self) -> None:
        payload = self.complete_bundle()
        payload["schemaVersion"] = "2.0"
        with self.assertRaises(ValueError):
            EvidenceBundle.from_dict(payload)


if __name__ == "__main__":
    unittest.main()
