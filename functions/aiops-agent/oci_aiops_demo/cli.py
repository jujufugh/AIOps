from __future__ import annotations

import argparse
import json
from pathlib import Path

from .orchestrator import AIOpsOrchestrator


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the OCI AIOps demo workflow against an alarm payload.")
    parser.add_argument("payload", type=Path, help="Path to an OCI alarm/event payload JSON file.")
    parser.add_argument("--execute", action="store_true", help="Disable dry-run mode for approved non-human actions.")
    parser.add_argument(
        "--include-raw",
        action="store_true",
        help="Include the unredacted source payload in local debug output.",
    )
    args = parser.parse_args()

    payload = json.loads(args.payload.read_text(encoding="utf-8"))
    result = AIOpsOrchestrator(dry_run=not args.execute).run(payload)
    print(
        json.dumps(
            result.to_dict(include_raw=args.include_raw),
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
