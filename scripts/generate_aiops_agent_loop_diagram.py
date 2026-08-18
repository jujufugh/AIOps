#!/usr/bin/env python3
"""Generate the editable circular AIOps agent-loop diagram and its SVG."""

from __future__ import annotations

from hashlib import sha256
from html import escape
import json
from math import cos, hypot, inf, pi, sin
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "diagrams"
WIDTH = 1900
HEIGHT = 1720

BG = "#f8fafc"
TEXT = "#172033"
MUTED = "#475569"
GREEN = "#15803d"
GREEN_DARK = "#166534"
GREEN_FILL = "#dcfce7"
GREEN_SOFT = "#ecfdf5"
ORANGE = "#b45309"
ORANGE_FILL = "#fef3c7"

UPDATED = 1785500000000


def _seed(identifier: str) -> int:
    return int.from_bytes(sha256(identifier.encode("utf-8")).digest()[:4], "big") & 0x7FFFFFFF


def _base(
    identifier: str,
    element_type: str,
    x: float,
    y: float,
    width: float,
    height: float,
    *,
    stroke: str,
    fill: str,
    stroke_style: str = "solid",
    stroke_width: int = 2,
    opacity: int = 100,
) -> dict[str, Any]:
    return {
        "id": identifier,
        "type": element_type,
        "x": x,
        "y": y,
        "width": width,
        "height": height,
        "angle": 0,
        "strokeColor": stroke,
        "backgroundColor": fill,
        "fillStyle": "solid",
        "strokeWidth": stroke_width,
        "strokeStyle": stroke_style,
        "roughness": 0,
        "opacity": opacity,
        "groupIds": [],
        "frameId": None,
        "roundness": {"type": 3} if element_type == "rectangle" else None,
        "seed": _seed(identifier),
        "version": 1,
        "versionNonce": _seed(identifier + ":version"),
        "isDeleted": False,
        "boundElements": [],
        "updated": UPDATED,
        "link": None,
        "locked": False,
    }


def rectangle(
    identifier: str,
    x: float,
    y: float,
    width: float,
    height: float,
    *,
    stroke: str,
    fill: str,
    stroke_style: str = "solid",
    stroke_width: int = 2,
    opacity: int = 100,
) -> dict[str, Any]:
    return _base(
        identifier,
        "rectangle",
        x,
        y,
        width,
        height,
        stroke=stroke,
        fill=fill,
        stroke_style=stroke_style,
        stroke_width=stroke_width,
        opacity=opacity,
    )


def ellipse(
    identifier: str,
    x: float,
    y: float,
    width: float,
    height: float,
    *,
    stroke: str,
    fill: str,
    stroke_style: str = "solid",
    stroke_width: int = 2,
    opacity: int = 100,
) -> dict[str, Any]:
    return _base(
        identifier,
        "ellipse",
        x,
        y,
        width,
        height,
        stroke=stroke,
        fill=fill,
        stroke_style=stroke_style,
        stroke_width=stroke_width,
        opacity=opacity,
    )


def diamond(
    identifier: str,
    x: float,
    y: float,
    width: float,
    height: float,
    *,
    stroke: str,
    fill: str,
) -> dict[str, Any]:
    return _base(
        identifier,
        "diamond",
        x,
        y,
        width,
        height,
        stroke=stroke,
        fill=fill,
    )


def text_element(
    identifier: str,
    text: str,
    x: float,
    y: float,
    width: float,
    *,
    font_size: int = 16,
    color: str = TEXT,
    align: str = "center",
    font_family: int = 1,
) -> dict[str, Any]:
    lines = text.splitlines() or [""]
    height = max(font_size * 1.22 * len(lines), font_size * 1.22)
    value = _base(
        identifier,
        "text",
        x,
        y,
        width,
        height,
        stroke=color,
        fill="transparent",
        stroke_width=1,
    )
    value.update(
        {
            "fontSize": font_size,
            "fontFamily": font_family,
            "text": text,
            "textAlign": align,
            "verticalAlign": "middle",
            "containerId": None,
            "originalText": text,
            "autoResize": False,
            "lineHeight": 1.22,
        }
    )
    return value


def arrow(
    identifier: str,
    points: list[tuple[float, float]],
    *,
    color: str,
    stroke_style: str = "solid",
    stroke_width: int = 3,
) -> dict[str, Any]:
    start_x, start_y = points[0]
    relative = [[x - start_x, y - start_y] for x, y in points]
    xs = [point[0] for point in relative]
    ys = [point[1] for point in relative]
    value = _base(
        identifier,
        "arrow",
        start_x,
        start_y,
        max(xs) - min(xs),
        max(ys) - min(ys),
        stroke=color,
        fill="transparent",
        stroke_style=stroke_style,
        stroke_width=stroke_width,
    )
    value.update(
        {
            "points": relative,
            "lastCommittedPoint": None,
            "startBinding": None,
            "endBinding": None,
            "startArrowhead": None,
            "endArrowhead": "arrow",
            "elbowed": False,
        }
    )
    return value


SHAPES: list[dict[str, Any]] = []
LABELS: list[dict[str, Any]] = []
EDGES: list[dict[str, Any]] = []


def add_box(
    identifier: str,
    center: tuple[float, float],
    size: tuple[float, float],
    label: str,
    *,
    stroke: str = GREEN,
    fill: str = GREEN_FILL,
    stroke_style: str = "solid",
    font_size: int = 15,
) -> None:
    cx, cy = center
    width, height = size
    x = cx - width / 2
    y = cy - height / 2
    SHAPES.append(
        rectangle(
            identifier,
            x,
            y,
            width,
            height,
            stroke=stroke,
            fill=fill,
            stroke_style=stroke_style,
        )
    )
    line_count = max(len(label.splitlines()), 1)
    text_height = font_size * 1.22 * line_count
    LABELS.append(
        text_element(
            identifier + ":text",
            label,
            x + 12,
            y + (height - text_height) / 2,
            width - 24,
            font_size=font_size,
        )
    )


def add_policy(
    identifier: str,
    center: tuple[float, float],
    size: tuple[float, float],
    label: str,
) -> None:
    cx, cy = center
    width, height = size
    x = cx - width / 2
    y = cy - height / 2
    SHAPES.append(diamond(identifier, x, y, width, height, stroke=GREEN, fill=GREEN_FILL))
    lines = label.splitlines()
    font_size = 14
    text_height = font_size * 1.22 * len(lines)
    LABELS.append(
        text_element(
            identifier + ":text",
            label,
            x + width * 0.19,
            y + (height - text_height) / 2,
            width * 0.62,
            font_size=font_size,
        )
    )


def add_edge(
    identifier: str,
    points: Iterable[tuple[float, float]],
    *,
    color: str = GREEN,
    stroke_style: str = "solid",
    stroke_width: int = 3,
) -> None:
    EDGES.append(
        arrow(
            identifier,
            list(points),
            color=color,
            stroke_style=stroke_style,
            stroke_width=stroke_width,
        )
    )


def _boundary_segment(
    start: tuple[float, float],
    end: tuple[float, float],
    start_size: tuple[float, float],
    end_size: tuple[float, float],
    *,
    gap: float = 12,
) -> tuple[tuple[float, float], tuple[float, float]]:
    dx = end[0] - start[0]
    dy = end[1] - start[1]
    distance = hypot(dx, dy)
    ux = dx / distance
    uy = dy / distance

    def boundary_distance(size: tuple[float, float]) -> float:
        half_width = size[0] / 2
        half_height = size[1] / 2
        along_x = half_width / abs(ux) if abs(ux) > 1e-9 else inf
        along_y = half_height / abs(uy) if abs(uy) > 1e-9 else inf
        return min(along_x, along_y)

    start_distance = boundary_distance(start_size) + gap
    end_distance = boundary_distance(end_size) + gap
    return (
        (start[0] + ux * start_distance, start[1] + uy * start_distance),
        (end[0] - ux * end_distance, end[1] - uy * end_distance),
    )


# Title and compact legend.
LABELS.append(
    text_element(
        "title",
        "OCI AIOps Agent Loop — Currently Wired Local Workflow",
        60,
        30,
        1280,
        font_size=34,
        align="left",
    )
)
LABELS.append(
    text_element(
        "subtitle",
        "Clockwise path. One invocation is bounded; the loop closes when the next trusted signal starts a new run.",
        60,
        82,
        1300,
        font_size=17,
        color=MUTED,
        align="left",
        font_family=2,
    )
)
add_edge("legend:current", [(1450, 48), (1535, 48)], color=GREEN)
LABELS.append(
    text_element(
        "legend:current:text",
        "invoked local path",
        1550,
        35,
        250,
        font_size=14,
        color=MUTED,
        align="left",
        font_family=2,
    )
)
add_edge(
    "legend:replay",
    [(1450, 82), (1535, 82)],
    color=GREEN_DARK,
    stroke_style="dashed",
    stroke_width=2,
)
LABELS.append(
    text_element(
        "legend:replay:text",
        "exact replay shortcut",
        1550,
        69,
        260,
        font_size=14,
        color=MUTED,
        align="left",
        font_family=2,
    )
)


# Circular workflow ring and its twelve stages.
CENTER = (950.0, 840.0)
RADIUS_X = 700.0
RADIUS_Y = 530.0
NODE_SIZE = (255.0, 108.0)
POLICY_SIZE = (220.0, 142.0)

SHAPES.append(
    ellipse(
        "loop:ring",
        CENTER[0] - RADIUS_X,
        CENTER[1] - RADIUS_Y,
        RADIUS_X * 2,
        RADIUS_Y * 2,
        stroke=GREEN,
        fill="transparent",
        stroke_width=5,
        opacity=24,
    )
)

node_specs = [
    ("normalize", "1  Normalize\nAlarmPayload.from_dict\ntrusted event payload"),
    ("scope", "2  Scope + replay\nget / reserve / fence\nFunction store only"),
    ("collect", "3  Collect evidence\nEvidenceCollector\ndeterministic fixtures"),
    ("detect", "4  Detect\nDetector.classify\nsignal + severity"),
    ("plan", "5  Plan\nPlanner.create_plan\nread-only / mutation-shaped"),
    ("evaluate", "6  Evaluate\nEvaluator.evaluate\npolicy + confidence"),
    ("policy", "Policy state\nAPPROVED\nPENDING_APPROVAL\nREJECTED"),
    ("execute", "7  Execute\nblocked / awaiting / dry-run\nNO OCI mutation adapter"),
    ("verify", "8  Verify\nVerifier.verify\nfresh bound telemetry required"),
    ("report", "9  Report\nReporter.create_report\nincident ID + RCA"),
    ("persist", "10  Assemble + persist\nWorkflowResult\nstore.put when configured"),
    ("respond", "11  Return response\nFunction: redacted JSON\nCLI: printed JSON"),
]

centers: list[tuple[float, float]] = []
sizes: list[tuple[float, float]] = []
for index, (identifier, label) in enumerate(node_specs):
    angle = -pi / 2 + index * (2 * pi / len(node_specs))
    center = (
        CENTER[0] + RADIUS_X * cos(angle),
        CENTER[1] + RADIUS_Y * sin(angle),
    )
    size = POLICY_SIZE if identifier == "policy" else NODE_SIZE
    centers.append(center)
    sizes.append(size)
    if identifier == "policy":
        add_policy("loop:" + identifier, center, size, label)
    else:
        add_box("loop:" + identifier, center, size, label)

for index, (identifier, _) in enumerate(node_specs):
    next_index = (index + 1) % len(node_specs)
    start, end = _boundary_segment(
        centers[index],
        centers[next_index],
        sizes[index],
        sizes[next_index],
    )
    add_edge(f"loop:{identifier}-to-{node_specs[next_index][0]}", [start, end])


# Exact replay bypasses evidence collection and returns the stored scoped result.
scope_center = centers[1]
respond_center = centers[11]
add_edge(
    "loop:exact-replay-shortcut",
    [
        (scope_center[0] - 100, scope_center[1] + 72),
        (1160, 505),
        (740, 505),
        (respond_center[0] + 100, respond_center[1] + 72),
    ],
    color=GREEN_DARK,
    stroke_style="dashed",
    stroke_width=2,
)
LABELS.append(
    text_element(
        "loop:replay-label",
        "existing exact scoped result → replay=True → return stored result",
        690,
        472,
        520,
        font_size=14,
        color=GREEN_DARK,
        font_family=2,
    )
)


# Orchestrator and safety boundary at the center of the loop.
add_box(
    "loop:orchestrator",
    (950, 790),
    (570, 170),
    "AIOpsOrchestrator.run_with_status\ncoordinates one bounded workflow\nand returns one WorkflowResult",
    stroke=GREEN_DARK,
    fill=GREEN_SOFT,
    font_size=20,
)
LABELS.append(
    text_element(
        "loop:mode",
        "observe  →  reason  →  decide  →  act  →  verify  →  learn",
        650,
        895,
        600,
        font_size=16,
        color=GREEN_DARK,
        font_family=2,
    )
)
add_box(
    "loop:boundary",
    (950, 995),
    (650, 100),
    "FAIL-CLOSED LOCAL BOUNDARY\nNo live collector • no workload mutation\nblocked, dry-run, diagnostics, or unbound telemetry remain unresolved",
    stroke=ORANGE,
    fill=ORANGE_FILL,
    stroke_style="dotted",
    font_size=14,
)


# Labels that clarify the conceptual loop without implying internal recurrence.
LABELS.append(
    text_element(
        "loop:next-signal",
        "next trusted signal",
        675,
        225,
        250,
        font_size=15,
        color=GREEN_DARK,
        font_family=2,
    )
)
LABELS.append(
    text_element(
        "loop:policy-note",
        "all policy states produce an executor outcome",
        815,
        1490,
        310,
        font_size=14,
        color=MUTED,
        font_family=2,
    )
)


# Footer boundary statement.
SHAPES.append(
    rectangle(
        "footer",
        60,
        1585,
        1780,
        68,
        stroke=GREEN,
        fill=GREEN_SOFT,
        stroke_width=2,
    )
)
LABELS.append(
    text_element(
        "footer:text",
        "CURRENT IMPLEMENTATION • Function replay is process-local and TTL-bound. CLI has no replay store. Execution labels are simulated; verification needs fresh bound telemetry.",
        95,
        1605,
        1710,
        font_size=14,
        color=GREEN_DARK,
        font_family=2,
    )
)


def _svg_dash(style: str) -> str:
    if style == "dashed":
        return ' stroke-dasharray="10 8"'
    if style == "dotted":
        return ' stroke-dasharray="3 8"'
    return ""


def _svg_font(element: dict[str, Any]) -> str:
    if element.get("fontFamily") == 1:
        return "Virgil, 'Comic Sans MS', sans-serif"
    return "Arial, sans-serif"


def _svg_text(element: dict[str, Any]) -> str:
    lines = str(element["text"]).splitlines() or [""]
    size = int(element["fontSize"])
    line_height = size * 1.22
    align = element.get("textAlign", "center")
    if align == "left":
        anchor = "start"
        x = element["x"]
    elif align == "right":
        anchor = "end"
        x = element["x"] + element["width"]
    else:
        anchor = "middle"
        x = element["x"] + element["width"] / 2
    start_y = element["y"] + size
    spans = []
    for index, line in enumerate(lines):
        y = start_y + index * line_height
        spans.append(f'<tspan x="{x:g}" y="{y:g}">{escape(line) if line else " "}</tspan>')
    return (
        f'<text text-anchor="{anchor}" font-family="{escape(_svg_font(element))}" '
        f'font-size="{size}" font-weight="400" fill="{element["strokeColor"]}">'
        + "".join(spans)
        + "</text>"
    )


def _svg_shape(element: dict[str, Any]) -> str:
    dash = _svg_dash(element["strokeStyle"])
    opacity = element.get("opacity", 100) / 100
    if element["type"] == "diamond":
        x = element["x"]
        y = element["y"]
        width = element["width"]
        height = element["height"]
        points = (
            f"{x + width / 2:g},{y:g} {x + width:g},{y + height / 2:g} "
            f"{x + width / 2:g},{y + height:g} {x:g},{y + height / 2:g}"
        )
        return (
            f'<polygon points="{points}" fill="{element["backgroundColor"]}" '
            f'stroke="{element["strokeColor"]}" stroke-width="{element["strokeWidth"]}"'
            f'{dash} opacity="{opacity:g}"/>'
        )
    if element["type"] == "ellipse":
        cx = element["x"] + element["width"] / 2
        cy = element["y"] + element["height"] / 2
        rx = element["width"] / 2
        ry = element["height"] / 2
        return (
            f'<ellipse cx="{cx:g}" cy="{cy:g}" rx="{rx:g}" ry="{ry:g}" '
            f'fill="{element["backgroundColor"]}" stroke="{element["strokeColor"]}" '
            f'stroke-width="{element["strokeWidth"]}"{dash} opacity="{opacity:g}"/>'
        )
    return (
        f'<rect x="{element["x"]:g}" y="{element["y"]:g}" '
        f'width="{element["width"]:g}" height="{element["height"]:g}" rx="16" '
        f'fill="{element["backgroundColor"]}" stroke="{element["strokeColor"]}" '
        f'stroke-width="{element["strokeWidth"]}"{dash} opacity="{opacity:g}"/>'
    )


def _svg_edge(element: dict[str, Any]) -> str:
    absolute = [
        (element["x"] + point[0], element["y"] + point[1])
        for point in element["points"]
    ]
    points = " ".join(f"{x:g},{y:g}" for x, y in absolute)
    dash = _svg_dash(element["strokeStyle"])
    return (
        f'<polyline points="{points}" fill="none" stroke="{element["strokeColor"]}" '
        f'stroke-width="{element["strokeWidth"]}" stroke-linecap="round" '
        f'stroke-linejoin="round"{dash} marker-end="url(#arrow-end)"/>'
    )


def write_excalidraw() -> Path:
    payload = {
        "type": "excalidraw",
        "version": 2,
        "source": "https://excalidraw.com",
        "elements": EDGES + SHAPES + LABELS,
        "appState": {
            "gridSize": None,
            "viewBackgroundColor": BG,
            "currentItemFontFamily": 1,
        },
        "files": {},
    }
    path = OUT / "aiops-agent-loop-circle.excalidraw"
    path.write_text(json.dumps(payload, indent="\t", ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def write_svg() -> Path:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title desc">',
        '<title id="title">OCI AIOps Agent circular workflow loop</title>',
        '<desc id="desc">Clockwise circular diagram of the currently wired local AIOps agent workflow, including exact replay, policy outcomes, verification, reporting, and the fail-closed local boundary.</desc>',
        '<defs><marker id="arrow-end" markerWidth="10" markerHeight="10" refX="8" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L0,8 L9,4 z" fill="context-stroke"/></marker></defs>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{BG}"/>',
    ]
    parts.extend(_svg_edge(element) for element in EDGES)
    parts.extend(_svg_shape(element) for element in SHAPES)
    parts.extend(_svg_text(element) for element in LABELS)
    parts.append("</svg>")
    path = OUT / "aiops-agent-loop-circle.svg"
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    return path


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    print(write_excalidraw())
    print(write_svg())


if __name__ == "__main__":
    main()
