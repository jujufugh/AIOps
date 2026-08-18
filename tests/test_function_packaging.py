"""Offline contracts for the path-confined Function package builder."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "package_function",
    ROOT / "scripts" / "package_function.py",
)
assert SPEC is not None and SPEC.loader is not None
PACKAGE_FUNCTION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE_FUNCTION)


class FunctionPackagingTests(unittest.TestCase):
    def test_checked_in_function_package_is_byte_identical_to_shared_source(self) -> None:
        source_root = ROOT / "src" / "oci_aiops_demo"
        packaged_root = (
            ROOT / "functions" / "aiops-agent" / "oci_aiops_demo"
        )
        source_files = {
            path.relative_to(source_root): path.read_bytes()
            for path in source_root.rglob("*.py")
            if "__pycache__" not in path.parts
        }
        packaged_files = {
            path.relative_to(packaged_root): path.read_bytes()
            for path in packaged_root.rglob("*.py")
            if "__pycache__" not in path.parts
        }
        self.assertEqual(packaged_files, source_files)

    def test_deployment_manifest_is_absent_until_supply_chain_is_pinned(self) -> None:
        function_root = ROOT / "functions" / "aiops-agent"
        self.assertFalse(
            (function_root / "func.yaml").exists(),
            "func.yaml must remain absent until images and dependencies are pinned",
        )
        checked_in_text = "\n".join(
            path.read_text(encoding="utf-8")
            for path in function_root.rglob("*")
            if path.is_file()
            and "__pycache__" not in path.parts
            and "oci_aiops_demo" not in path.parts
        )
        self.assertNotIn("fnproject/python:", checked_in_text)

    def test_paths_outside_repository_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "inside the repository"):
            PACKAGE_FUNCTION._validated_path(
                Path("/tmp/aiops-function-package"),
                label="destination",
            )

    def test_source_and_destination_cannot_nest_in_either_direction(self) -> None:
        source = ROOT / "src" / "oci_aiops_demo"
        for destination in (
            source,
            source / "nested-package",
            ROOT / "src",
        ):
            with self.subTest(destination=destination):
                with self.assertRaisesRegex(ValueError, "must not overlap"):
                    PACKAGE_FUNCTION.package_function(source, destination)

    def test_source_tree_symlinks_are_rejected_before_any_copy(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix=".function-package-test-",
            dir=ROOT,
        ) as temporary:
            test_root = Path(temporary)
            source = test_root / "source"
            destination = test_root / "destination"
            outside = test_root / "outside.py"
            source.mkdir()
            outside.write_text("SENSITIVE = True\n", encoding="utf-8")
            link = source / "linked.py"
            try:
                os.symlink(outside, link)
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"symlinks are unavailable: {exc}")

            with mock.patch.object(
                PACKAGE_FUNCTION.shutil,
                "copytree",
                side_effect=AssertionError("copy started before symlink rejection"),
            ) as copytree:
                with self.assertRaisesRegex(ValueError, "must not contain symlinks"):
                    PACKAGE_FUNCTION.package_function(source, destination)

            copytree.assert_not_called()
            self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
