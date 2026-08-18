"""Offline checks that checked-in PRD examples agree with local contracts."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
import unittest

from oci_aiops_demo.evidence_contracts import EvidenceBundle
from oci_aiops_demo.governed_approval import validate_authorization
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan


ROOT = Path(__file__).parents[1]


def _section_json(path: Path, heading: str) -> dict:
    text = path.read_text(encoding="utf-8")
    start = text.index(heading)
    match = re.search(r"```json\n(.*?)\n```", text[start:], re.DOTALL)
    if not match:
        raise AssertionError(f"no JSON example under {heading!r}")
    return json.loads(match.group(1))


class DocumentedContractTests(unittest.TestCase):
    def test_prd01_evidence_bundle_example_is_parser_valid(self) -> None:
        payload = _section_json(
            ROOT / "docs/prds/01-database-signal-and-evidence-fabric.md",
            "### EvidenceBundle contract",
        )
        bundle = EvidenceBundle.from_dict(payload)
        self.assertEqual(bundle.provenance["profileDigest"], payload["profileDigest"])

    def test_prd03_evidence_bundle_example_is_parser_valid(self) -> None:
        payload = _section_json(
            ROOT / "docs/prds/03-database-incident-detection-and-diagnosis.md",
            "### EvidenceBundle interface",
        )
        bundle = EvidenceBundle.from_dict(payload)
        self.assertEqual(bundle.provenance["target"], "profile-v1")
        self.assertEqual(bundle.provenance["profileDigest"], payload["profileDigest"])

    def test_canonical_event_docs_require_trust_bindings_and_pointer_only_payloads(self) -> None:
        architecture = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
        prd03 = (ROOT / "docs/prds/03-database-incident-detection-and-diagnosis.md").read_text(encoding="utf-8")
        for text in (architecture, prd03):
            self.assertIn("tenancyId", text)
            self.assertIn("producer", text)
            self.assertIn("inline payloads are", text)
            self.assertIn("prohibited", text)
            self.assertIn("object://evidence/sha256", text)

    def test_prd04_governance_examples_use_executable_camel_case_bindings(self) -> None:
        path = ROOT / "docs/prds/04-governed-remediation-and-continuous-verification.md"
        text = path.read_text(encoding="utf-8")
        plan_payload = _section_json(path, "### `RemediationPlan`")
        grant = _section_json(path, "### `ApprovalGrant`")
        now = datetime(2026, 7, 17, 17, 45, tzinfo=timezone.utc)
        plan = GovernedRemediationPlan.from_dict(plan_payload, trusted_now=now)
        self.assertTrue(plan.validate_digest())
        self.assertEqual(plan.data["target"]["tenancyId"], grant["tenancyId"])
        self.assertEqual(plan.data["target"]["compartmentId"], grant["compartmentId"])
        self.assertEqual(plan.plan_digest, grant["planDigest"])
        expected_keys = (
            "incidentId", "planDigest", "requiredEvidenceProfile",
            "requiredEvidenceProfileDigest", "actionType", "parameters",
            "parametersDigest", "targetResourceId", "tenancyId", "compartmentId",
            "policyVersion", "executorIdentity", "executionGeneration",
            "approverIdentity", "signingKeyId", "nonce",
        )
        expected = {key: grant[key] for key in expected_keys}
        validate_authorization(
            grant,
            b"x" * 32,
            now=now,
            expected=expected,
            authorized_approvers={"dba@example.com"},
            trusted_signing_key_ids={"local-test-key-v1"},
        )
        for payload in (plan_payload, grant):
            self.assertNotIn("tenant_id", payload)
            self.assertNotIn("execution_generation", payload)
        self.assertIn("raw signed envelope supplied to the call", text)
        self.assertIn("compact, in-process `VerificationResult`", text)
        self.assertIn("target-only design work", text)


if __name__ == "__main__":
    unittest.main()
