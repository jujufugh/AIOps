#!/usr/bin/env python3
"""Atomically stage the shared package for the OCI Function.

The Function build context is intentionally kept out of ``src``.  This helper
copies the package into a sibling staging directory, swaps it into place, and
removes only the previous, explicitly validated destination.  It never uses a
repository-wide cleanup or an unresolved glob.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = REPOSITORY_ROOT / "src" / "oci_aiops_demo"
DEFAULT_DESTINATION = REPOSITORY_ROOT / "functions" / "aiops-agent" / "oci_aiops_demo"


def _validated_path(value: Path, *, label: str) -> Path:
    resolved = value.expanduser().resolve()
    if not resolved.is_relative_to(REPOSITORY_ROOT):
        raise ValueError(f"{label} must remain inside the repository")
    if resolved == REPOSITORY_ROOT:
        raise ValueError(f"{label} cannot be the repository root")
    return resolved


def _reject_source_symlinks(source: Path) -> None:
    """Fail closed before copying a source tree containing any symlink."""

    def raise_walk_error(error: OSError) -> None:
        raise error

    for directory, directory_names, file_names in os.walk(
        source,
        topdown=True,
        onerror=raise_walk_error,
        followlinks=False,
    ):
        for name in (*directory_names, *file_names):
            candidate = Path(directory) / name
            if candidate.is_symlink():
                relative = candidate.relative_to(source)
                raise ValueError(
                    f"Function package source must not contain symlinks: {relative}"
                )


def package_function(source: Path = DEFAULT_SOURCE, destination: Path = DEFAULT_DESTINATION) -> None:
    source = _validated_path(source, label="source")
    destination = _validated_path(destination, label="destination")
    if not source.is_dir():
        raise FileNotFoundError(f"Function package source is not a directory: {source}")
    if (
        destination == source
        or source.is_relative_to(destination)
        or destination.is_relative_to(source)
    ):
        raise ValueError("source and destination must not overlap")
    _reject_source_symlinks(source)
    destination_parent = destination.parent
    destination_parent.mkdir(parents=True, exist_ok=True)

    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.staging-", dir=destination_parent))
    backup: Path | None = None
    try:
        staged_package = staging / destination.name
        shutil.copytree(
            source,
            staged_package,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                "__pycache__",
                "*.pyc",
                "*.pyo",
                ".DS_Store",
            ),
        )
        # Preserve-then-reject also closes the window in which a link appears
        # after the mandatory source-tree preflight.
        _reject_source_symlinks(staged_package)
        if destination.exists() or destination.is_symlink():
            backup = destination_parent / f".{destination.name}.previous-{os.getpid()}"
            if backup.exists() or backup.is_symlink():
                raise FileExistsError(f"refusing to overwrite existing backup: {backup}")
            os.replace(destination, backup)
        os.replace(staged_package, destination)
        if backup is not None:
            if backup.is_dir() and not backup.is_symlink():
                shutil.rmtree(backup)
            else:
                backup.unlink()
    except Exception:
        if backup is not None and backup.exists() and not destination.exists():
            os.replace(backup, destination)
        raise
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--destination", type=Path, default=DEFAULT_DESTINATION)
    args = parser.parse_args(argv)
    try:
        package_function(args.source, args.destination)
    except (FileExistsError, FileNotFoundError, OSError, ValueError) as exc:
        print(f"function-package: {exc}", file=sys.stderr)
        return 2
    print(f"Function package synced into {args.destination.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
