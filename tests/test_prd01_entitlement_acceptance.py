"""RED acceptance contracts for PRD01-AC-006 database entitlements.

These tests intentionally keep PDB request attributes separate from the
associated CDB management record.  A PDB must not inherit entitlement from
its own fixture when the CDB prerequisite is absent or insufficient.
"""

from __future__ import annotations

import unittest

from oci_aiops_demo.database_capabilities import capability_matrix


def pdb_profile(**overrides: object) -> dict[str, object]:
    """Return a fully entitled-looking PDB request with optional overrides."""
    profile: dict[str, object] = {
        "dbmTier": "full",
        "databaseVersion": "19c",
        "edition": "EE",
        "targetType": "PDB",
    }
    profile.update(overrides)
    return profile


def associated_cdb(*, tier: object = "full", version: object = "19c") -> dict[str, object]:
    return {"dbmTier": tier, "databaseVersion": version, "edition": "EE"}


class PRD01EntitlementAcceptanceTests(unittest.TestCase):
    def test_pdb_requires_explicit_full_supported_associated_cdb(self) -> None:
        denied_profiles = (
            pdb_profile(),
            pdb_profile(associatedCdb=None),
            pdb_profile(associatedCdb={"dbmTier": "full"}),
            pdb_profile(associatedCdb={"dbmTier": "full", "databaseVersion": "not-a-version"}),
            pdb_profile(associatedCdb=associated_cdb(tier="basic")),
            pdb_profile(associatedCdb=associated_cdb(tier="mystery")),
        )
        for profile in denied_profiles:
            with self.subTest(profile=profile):
                self.assertNotEqual(capability_matrix(profile)["pdb"]["state"], "available")

        permitted = pdb_profile(associatedCdb=associated_cdb())
        self.assertEqual(capability_matrix(permitted)["pdb"]["state"], "available")

    def test_pre_19c_associated_cdb_denies_pdb_even_when_pdb_says_19c(self) -> None:
        profile = pdb_profile(
            associatedCdb=associated_cdb(version="18c"),
        )
        self.assertNotEqual(capability_matrix(profile)["pdb"]["state"], "available")

    def test_awr_and_addm_require_license_and_associated_cdb_prerequisite(self) -> None:
        # PDB-local attributes and licenses cannot bypass the CDB prerequisite.
        without_cdb = pdb_profile(awrLicensed=True, addmLicensed=True)
        matrix = capability_matrix(without_cdb)
        self.assertNotEqual(matrix["awr"]["state"], "available")
        self.assertNotEqual(matrix["addm"]["state"], "available")

        # Even with a valid associated CDB, each feature still needs its own
        # explicit license; neither license may be inferred from PDB inputs.
        cdb_ready = pdb_profile(associatedCdb=associated_cdb())
        for license_key, feature in (("awrLicensed", "awr"), ("addmLicensed", "addm")):
            with self.subTest(license_key=license_key):
                denied = capability_matrix(cdb_ready | {license_key: False})
                self.assertNotEqual(denied[feature]["state"], "available")

        licensed = capability_matrix(
            cdb_ready | {"awrLicensed": True, "addmLicensed": True}
        )
        self.assertEqual(licensed["awr"]["state"], "available")
        self.assertEqual(licensed["addm"]["state"], "available")

    def test_standard_edition_cdb_preserves_pdb_metrics_but_denies_ee_diagnostics(self) -> None:
        matrix = capability_matrix(
            pdb_profile(
                associatedCdb={
                    "dbmTier": "full",
                    "databaseVersion": "19c",
                    "edition": "SE",
                },
                awrLicensed=True,
                addmLicensed=True,
            )
        )
        self.assertEqual(matrix["pdb"]["state"], "available")
        self.assertEqual(matrix["full"]["DBTime"]["state"], "available")
        self.assertNotEqual(matrix["awr"]["state"], "available")
        self.assertNotEqual(matrix["addm"]["state"], "available")


if __name__ == "__main__":
    unittest.main()
