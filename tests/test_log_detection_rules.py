"""RED local contracts for PRD02 deterministic ingest-time labels."""

from __future__ import annotations

import unittest

from oci_aiops_demo.log_detection_rules import IngestLabelRule, label_record


class LogDetectionRuleTests(unittest.TestCase):
    def rule(self) -> IngestLabelRule:
        return IngestLabelRule.from_dict(
            {
                "id": "oracle-fatal-db-error",
                "version": "1.0",
                "sourceFamily": "database",
                "sourceIds": ["DBAlertLogSource"],
                "pattern": r"ORA-00600",
                "severity": "critical",
                "signature": "oracle internal database error",
            }
        )

    def test_deterministic_matching_record_emits_one_versioned_masked_label(self) -> None:
        label = label_record(
            self.rule(),
            source_id="DBAlertLogSource",
            parsed_message="ORA-00600 password=top-secret",
            entity={"id": "db-a", "type": "database"},
            dimensions={"database": "orders", "token": "secret"},
        )

        self.assertIsNotNone(label)
        assert label is not None
        self.assertEqual(label.rule_id, "oracle-fatal-db-error")
        self.assertEqual(label.rule_version, "1.0")
        self.assertEqual(label.severity, "critical")
        self.assertNotIn("top-secret", label.safe_summary)
        self.assertNotIn("ORA-00600", label.safe_summary)
        self.assertNotIn("token", label.dimensions)
        self.assertEqual(label.metric_name, "log_detection")

    def test_nonmatching_or_wrong_source_does_not_label(self) -> None:
        for source, message in (("DBAlertLogSource", "ORA-00001 duplicate key"), ("TNSAlertLogSource", "ORA-00600")):
            with self.subTest(source=source, message=message):
                self.assertIsNone(label_record(
                    self.rule(), source_id=source, parsed_message=message,
                    entity={"id": "db-a", "type": "database"}, dimensions={},
                ))

    def test_rule_requires_stable_version_severity_source_family_and_pattern(self) -> None:
        base = {
            "id": "oracle-fatal-db-error", "version": "1.0", "sourceFamily": "database",
            "sourceIds": ["DBAlertLogSource"], "pattern": "ORA-00600", "severity": "critical",
            "signature": "oracle internal database error",
        }
        for field, value in (("version", ""), ("sourceFamily", ""), ("pattern", ""), ("severity", "urgent")):
            candidate = dict(base)
            candidate[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    IngestLabelRule.from_dict(candidate)


if __name__ == "__main__":
    unittest.main()
