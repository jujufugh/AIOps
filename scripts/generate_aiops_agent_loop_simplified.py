#!/usr/bin/env python3
"""Generate a succinct circular AIOps agent-loop diagram."""

from __future__ import annotations

import json
from math import cos, pi, sin
from pathlib import Path

import generate_aiops_agent_loop_diagram as base


WIDTH = 1600
HEIGHT = 1500
OUT = Path(__file__).resolve().parents[1] / "docs" / "diagrams"


def build() -> None:
    base.SHAPES.clear()
    base.LABELS.clear()
    base.EDGES.clear()

    base.LABELS.append(
        base.text_element(
            "title",
            "OCI AIOps Agent Loop",
            55,
            35,
            950,
            font_size=38,
            align="left",
        )
    )
    base.LABELS.append(
        base.text_element(
            "subtitle",
            "A governed cycle from trusted signal to reported outcome",
            55,
            92,
            980,
            font_size=19,
            color=base.MUTED,
            align="left",
            font_family=2,
        )
    )

    center = (800.0, 700.0)
    radius_x = 550.0
    radius_y = 450.0
    node_size = (245.0, 104.0)
    govern_size = (230.0, 142.0)

    base.SHAPES.append(
        base.ellipse(
            "loop:ring",
            center[0] - radius_x,
            center[1] - radius_y,
            radius_x * 2,
            radius_y * 2,
            stroke=base.GREEN,
            fill="transparent",
            stroke_width=5,
            opacity=22,
        )
    )

    stages = [
        ("observe", "1  Observe\nNormalize the signal"),
        ("context", "2  Scope & Replay\nBind context • deduplicate"),
        ("detect", "3  Collect & Detect\ndeterministic evidence\nclassify condition"),
        ("plan", "4  Plan\nChoose a safe response"),
        ("govern", "5  Govern\nAPPROVED\nPENDING_APPROVAL\nREJECTED"),
        ("act", "6  Simulate or Hold\nblocked • awaiting\ndry-run / executed label"),
        ("verify", "7  Verify\nfresh bound telemetry\notherwise unresolved"),
        ("report", "8  Report & Return\nreport • persist • respond"),
    ]

    centers: list[tuple[float, float]] = []
    sizes: list[tuple[float, float]] = []
    for index, (identifier, label) in enumerate(stages):
        angle = -pi / 2 + index * (2 * pi / len(stages))
        node_center = (
            center[0] + radius_x * cos(angle),
            center[1] + radius_y * sin(angle),
        )
        size = govern_size if identifier == "govern" else node_size
        centers.append(node_center)
        sizes.append(size)
        if identifier == "govern":
            base.add_policy("loop:govern", node_center, size, label)
        else:
            base.add_box(
                "loop:" + identifier,
                node_center,
                size,
                label,
                font_size=17,
            )

    for index, (identifier, _) in enumerate(stages):
        next_index = (index + 1) % len(stages)
        start, end = base._boundary_segment(
            centers[index],
            centers[next_index],
            sizes[index],
            sizes[next_index],
            gap=14,
        )
        base.add_edge(
            f"loop:{identifier}-to-{stages[next_index][0]}",
            [start, end],
            stroke_width=4,
        )

    base.add_box(
        "loop:orchestrator",
        (800, 665),
        (500, 150),
        "AIOps Agent\norchestrates one safe, bounded run",
        stroke=base.GREEN_DARK,
        fill=base.GREEN_SOFT,
        font_size=23,
    )
    base.LABELS.append(
        base.text_element(
            "loop:purpose",
            "observe  →  detect  →  decide  →  simulate  →  verify  →  report",
            455,
            755,
            690,
            font_size=16,
            color=base.GREEN_DARK,
            font_family=2,
        )
    )

    context_center = centers[1]
    report_center = centers[7]
    base.add_edge(
        "loop:replay-shortcut",
        [
            (context_center[0] - 95, context_center[1] + 66),
            (1030, 470),
            (570, 470),
            (report_center[0] + 95, report_center[1] + 66),
        ],
        color=base.GREEN_DARK,
        stroke_style="dashed",
        stroke_width=2,
    )
    base.LABELS.append(
        base.text_element(
            "loop:replay-label",
            "exact scoped match → return",
            665,
            435,
            270,
            font_size=15,
            color=base.GREEN_DARK,
            font_family=2,
        )
    )

    base.add_box(
        "loop:boundary",
        (800, 870),
        (610, 92),
        "LOCAL DEMO BOUNDARY\nNo live OCI collection or mutation • fresh bound telemetry is required to resolve",
        stroke=base.ORANGE,
        fill=base.ORANGE_FILL,
        stroke_style="dotted",
        font_size=15,
    )

    base.LABELS.append(
        base.text_element(
            "loop:next-signal",
            "next trusted signal",
            510,
            165,
            260,
            font_size=15,
            color=base.GREEN_DARK,
            font_family=2,
        )
    )

    base.SHAPES.append(
        base.rectangle(
            "footer",
            125,
            1345,
            1350,
            70,
            stroke=base.GREEN,
            fill=base.GREEN_SOFT,
            stroke_width=2,
        )
    )
    base.LABELS.append(
        base.text_element(
            "footer:text",
            "Function replay is process-local and TTL-bound • CLI has no replay store • the next signal starts a new run",
            170,
            1367,
            1260,
            font_size=16,
            color=base.GREEN_DARK,
            font_family=2,
        )
    )


def write_excalidraw() -> Path:
    payload = {
        "type": "excalidraw",
        "version": 2,
        "source": "https://excalidraw.com",
        "elements": base.EDGES + base.SHAPES + base.LABELS,
        "appState": {
            "gridSize": None,
            "viewBackgroundColor": base.BG,
            "currentItemFontFamily": 1,
        },
        "files": {},
    }
    path = OUT / "aiops-agent-loop-circle-simplified.excalidraw"
    path.write_text(json.dumps(payload, indent="\t", ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def write_svg() -> Path:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title desc">',
        '<title id="title">Simplified OCI AIOps Agent loop</title>',
        '<desc id="desc">Eight-stage clockwise loop from observing a trusted signal through scoped replay, evidence collection and detection, planning, governance, simulated action, verification, and reporting and return.</desc>',
        '<defs><marker id="arrow-end" markerWidth="10" markerHeight="10" refX="8" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L0,8 L9,4 z" fill="context-stroke"/></marker></defs>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{base.BG}"/>',
    ]
    parts.extend(base._svg_edge(element) for element in base.EDGES)
    parts.extend(base._svg_shape(element) for element in base.SHAPES)
    parts.extend(base._svg_text(element) for element in base.LABELS)
    parts.append("</svg>")
    path = OUT / "aiops-agent-loop-circle-simplified.svg"
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    return path


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    build()
    print(write_excalidraw())
    print(write_svg())


if __name__ == "__main__":
    main()
