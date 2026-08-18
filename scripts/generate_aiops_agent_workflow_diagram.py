#!/usr/bin/env python3
"""Generate the editable Excalidraw and SVG AIOps agent workflow diagram."""

from __future__ import annotations

from hashlib import sha256
from html import escape
import json
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "diagrams"
WIDTH = 2600
HEIGHT = 2260

BG = "#f8fafc"
TEXT = "#172033"
MUTED = "#475569"
BLUE = "#2563eb"
BLUE_FILL = "#dbeafe"
GREEN = "#15803d"
GREEN_FILL = "#dcfce7"
PURPLE = "#7e22ce"
PURPLE_FILL = "#f3e8ff"
ORANGE = "#b45309"
ORANGE_FILL = "#fef3c7"
RED = "#b91c1c"
RED_FILL = "#fee2e2"
GRAY = "#64748b"
GRAY_FILL = "#f1f5f9"

UPDATED = 1785486000000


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
    roughness: int = 0,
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
        "roughness": roughness,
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
    opacity: int = 100,
    stroke_width: int = 2,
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
    weight: int = 400,
) -> dict[str, Any]:
    del weight  # Excalidraw stores weight through the selected font face.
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
    stroke_width: int = 2,
    end_arrowhead: str | None = "arrow",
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
        roughness=0,
    )
    value.update(
        {
            "points": relative,
            "lastCommittedPoint": None,
            "startBinding": None,
            "endBinding": None,
            "startArrowhead": None,
            "endArrowhead": end_arrowhead,
            "elbowed": False,
        }
    )
    return value


SHAPES: list[dict[str, Any]] = []
LABELS: list[dict[str, Any]] = []
EDGES: list[dict[str, Any]] = []


def add_band(
    identifier: str,
    y: float,
    height: float,
    title: str,
    subtitle: str,
    *,
    stroke: str,
    fill: str,
) -> None:
    SHAPES.append(
        rectangle(
            identifier,
            40,
            y,
            2520,
            height,
            stroke=stroke,
            fill=fill,
            opacity=42,
        )
    )
    LABELS.append(
        text_element(
            identifier + ":title",
            title,
            65,
            y + 18,
            1600,
            font_size=24,
            color=stroke,
            align="left",
        )
    )
    LABELS.append(
        text_element(
            identifier + ":subtitle",
            subtitle,
            65,
            y + 54,
            2350,
            font_size=15,
            color=MUTED,
            align="left",
            font_family=2,
        )
    )


def add_box(
    identifier: str,
    x: float,
    y: float,
    width: float,
    height: float,
    label: str,
    *,
    stroke: str = GREEN,
    fill: str = GREEN_FILL,
    stroke_style: str = "solid",
    font_size: int = 16,
    color: str = TEXT,
    align: str = "center",
) -> None:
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
    lines = label.splitlines() or [""]
    text_height = font_size * 1.22 * len(lines)
    LABELS.append(
        text_element(
            identifier + ":text",
            label,
            x + 12,
            y + (height - text_height) / 2,
            width - 24,
            font_size=font_size,
            color=color,
            align=align,
        )
    )


def add_diamond(
    identifier: str,
    x: float,
    y: float,
    width: float,
    height: float,
    label: str,
    *,
    stroke: str = GREEN,
    fill: str = GREEN_FILL,
    font_size: int = 16,
) -> None:
    SHAPES.append(
        diamond(identifier, x, y, width, height, stroke=stroke, fill=fill)
    )
    lines = label.splitlines() or [""]
    text_height = font_size * 1.22 * len(lines)
    LABELS.append(
        text_element(
            identifier + ":text",
            label,
            x + width * 0.18,
            y + (height - text_height) / 2,
            width * 0.64,
            font_size=font_size,
        )
    )


def add_edge(
    identifier: str,
    points: Iterable[tuple[float, float]],
    *,
    color: str = GREEN,
    stroke_style: str = "solid",
    stroke_width: int = 2,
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


# Title and legend.
LABELS.append(
    text_element(
        "title",
        "OCI AIOps Agent — End-to-End Components and Workflow",
        60,
        26,
        1660,
        font_size=34,
        align="left",
    )
)
LABELS.append(
    text_element(
        "subtitle",
        "Actual entrypoint wiring, governed decision branches, standalone PRD contracts, and target OCI services",
        60,
        78,
        1830,
        font_size=17,
        color=MUTED,
        align="left",
        font_family=2,
    )
)
add_edge("legend:current", [(1870, 42), (1950, 42)], color=GREEN)
LABELS.append(text_element("legend:current:text", "currently invoked local path", 1965, 30, 270, font_size=14, color=MUTED, align="left", font_family=2))
add_edge("legend:standalone", [(1870, 74), (1950, 74)], color=PURPLE, stroke_style="dashed")
LABELS.append(text_element("legend:standalone:text", "executable standalone / tested seam", 1965, 62, 330, font_size=14, color=MUTED, align="left", font_family=2))
add_edge("legend:target", [(1870, 106), (1950, 106)], color=ORANGE, stroke_style="dotted")
LABELS.append(text_element("legend:target:text", "target-only OCI connection", 1965, 94, 290, font_size=14, color=MUTED, align="left", font_family=2))


# 1. Entrypoints and trust.
add_band(
    "band:entry",
    130,
    290,
    "1. Entrypoints, ingress, and trusted delivery",
    "Function and CLI both reach the generic orchestrator, but only the local-only Function path validates batches and uses scoped process-local replay.",
    stroke=BLUE,
    fill=BLUE_FILL,
)
add_box("entry:sources", 70, 235, 310, 120, "Operational signals\nMonitoring alarms\nDatabase Service events", stroke=BLUE, fill=BLUE_FILL)
add_box("entry:routing", 430, 225, 350, 140, "Target OCI routing\nEvents • Streaming\nConnector Hub • Notifications", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted")
add_box("entry:samples", 430, 372, 350, 38, "Local JSON samples", stroke=GREEN, fill=GREEN_FILL, font_size=14)
add_box("entry:function", 850, 205, 340, 105, "Function wrapper\nfunc.py\nlocal package only", stroke=BLUE, fill=BLUE_FILL)
add_box("entry:validation", 1240, 205, 390, 105, "Ingress validation\ningress.py + func.py\nsize • batch • poison isolation", stroke=GREEN, fill=GREEN_FILL)
add_box("entry:cli", 850, 330, 340, 80, "CLI\ncli.py • direct local file", stroke=GREEN, fill=GREEN_FILL)
add_box("entry:orchestrator", 1710, 245, 430, 120, "AIOpsOrchestrator\norchestrator.py\ncurrent generic local pipeline", stroke=GREEN, fill=GREEN_FILL, font_size=18)
add_box("entry:store", 2200, 245, 320, 120, "Function-scoped state\nScopedWorkflowStore\nin-memory • 900s TTL", stroke=PURPLE, fill=PURPLE_FILL, font_size=15)
add_edge("entry:sources-routing", [(380, 295), (430, 295)], color=ORANGE, stroke_style="dotted")
add_edge("entry:routing-function", [(780, 275), (850, 258)], color=ORANGE, stroke_style="dotted")
add_edge("entry:function-validation", [(1190, 258), (1240, 258)], color=GREEN)
add_edge("entry:validation-orchestrator", [(1630, 258), (1680, 258), (1680, 285), (1710, 285)], color=GREEN)
add_edge("entry:samples-cli", [(780, 391), (850, 370)], color=GREEN)
add_edge("entry:cli-orchestrator", [(1190, 370), (1660, 370), (1660, 325), (1710, 325)], color=GREEN)
add_edge("entry:store-orchestrator", [(2200, 305), (2140, 305)], color=PURPLE, stroke_style="dashed")


# 2. Actually wired generic workflow.
add_band(
    "band:wired",
    440,
    740,
    "2. Actually wired local agent workflow",
    "Solid arrows are invoked by the CLI or local-only Function handler. The generic collector uses deterministic placeholders and the executor has no OCI mutation implementation.",
    stroke=GREEN,
    fill=GREEN_FILL,
)
add_box("wired:orchestrator", 70, 535, 2460, 64, "AIOpsOrchestrator.run_with_status — coordinates one bounded local workflow and returns a WorkflowResult", stroke=GREEN, fill=GREEN_FILL, font_size=19)

step_y = 665
step_w = 250
step_h = 125
step_xs = [70, 350, 630, 910, 1190, 1470]
step_labels = [
    "1  Normalize\nAlarmPayload.from_dict\nmodels.py",
    "2  Scope + replay\nget / reserve / fence\nstate.py",
    "3  Collect evidence\nEvidenceCollector\ndeterministic fixtures",
    "4  Detect\nDetector.classify\nsignal + severity",
    "5  Plan\nPlanner.create_plan\nread-only or mutation-shaped",
    "6  Evaluate\nEvaluator.evaluate\npolicy + confidence",
]
for index, (x, label) in enumerate(zip(step_xs, step_labels), start=1):
    add_box(f"wired:step:{index}", x, step_y, step_w, step_h, label, font_size=15)
for index in range(1, 6):
    add_edge(
        f"wired:step:{index}-{index + 1}",
        [(step_xs[index - 1] + step_w, step_y + 62), (step_xs[index], step_y + 62)],
        color=GREEN,
    )

add_diamond("wired:policy", 1770, 650, 180, 160, "Policy\nstate?", stroke=GREEN, fill=GREEN_FILL, font_size=17)
add_edge("wired:evaluate-policy", [(1720, 727), (1770, 727)], color=GREEN)
add_box("wired:approved", 1975, 625, 130, 42, "APPROVED", stroke=GREEN, fill=GREEN_FILL, font_size=13)
add_box("wired:pending", 1975, 688, 180, 42, "PENDING_APPROVAL", stroke=ORANGE, fill=ORANGE_FILL, font_size=12)
add_box("wired:rejected", 1975, 751, 130, 42, "REJECTED", stroke=RED, fill=RED_FILL, font_size=13)
add_box("wired:executor", 2200, 650, 320, 160, "7  Executor\nblocked / awaiting approval\ndry-run or executed label\nNO OCI mutation adapter", stroke=GREEN, fill=GREEN_FILL, font_size=15)
add_edge("wired:policy-approved", [(1950, 690), (1962, 646), (1975, 646)], color=GREEN)
add_edge("wired:policy-pending", [(1950, 727), (1975, 709)], color=ORANGE)
add_edge("wired:policy-rejected", [(1950, 765), (1975, 772)], color=RED)
add_edge("wired:approved-executor", [(2105, 646), (2160, 646), (2160, 690), (2200, 690)], color=GREEN)
add_edge("wired:pending-executor", [(2155, 709), (2200, 725)], color=ORANGE)
add_edge("wired:rejected-executor", [(2105, 772), (2160, 772), (2160, 765), (2200, 765)], color=RED)

add_box("wired:verify", 2200, 895, 320, 135, "8  Verify\nVerifier.verify\nblocked/dry-run ⇒ unresolved\nrequires fresh bound telemetry", stroke=GREEN, fill=GREEN_FILL, font_size=15)
add_box("wired:report", 1810, 895, 320, 135, "9  Report\nReporter.create_report\nstable incident ID • RCA\nproblem recommendation", stroke=GREEN, fill=GREEN_FILL, font_size=15)
add_box("wired:result", 1420, 895, 320, 135, "10  Assemble + persist\nWorkflowResult\nstore.put when configured\nlease released or retained", stroke=GREEN, fill=GREEN_FILL, font_size=15)
add_box("wired:response", 1030, 895, 320, 135, "11  Return response\nFunction: redacted JSON\nCLI: printed JSON\nreplay flag when applicable", stroke=GREEN, fill=GREEN_FILL, font_size=15)
add_edge("wired:executor-verify", [(2360, 810), (2360, 895)], color=GREEN)
add_edge("wired:verify-report", [(2200, 962), (2130, 962)], color=GREEN)
add_edge("wired:report-result", [(1810, 962), (1740, 962)], color=GREEN)
add_edge("wired:result-response", [(1420, 962), (1350, 962)], color=GREEN)

add_box("wired:replay", 350, 830, 470, 72, "Existing exact scoped result → replay=True\nCLI has no store/replay branch", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_edge("wired:scope-replay", [(475, 790), (475, 830)], color=PURPLE, stroke_style="dashed")
add_edge("wired:replay-response", [(820, 866), (910, 866), (910, 962), (1030, 962)], color=PURPLE, stroke_style="dashed")
add_box("wired:boundary", 70, 1055, 880, 92, "FAIL-CLOSED LOCAL BOUNDARY\nNo live collector • no workload mutation • no resolution from API success, dry-run, diagnostics, or unbound telemetry", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=15)


# 3. Standalone and selectively wired contracts.
add_band(
    "band:contracts",
    1200,
    420,
    "3. Executable standalone and selectively wired governed contracts",
    "Dashed purple paths run in focused tests or through a programmatic API, but the current CLI and Function handler do not invoke them.",
    stroke=PURPLE,
    fill=PURPLE_FILL,
)
add_box("contracts:event", 70, 1300, 270, 110, "PRD03 input\nIncidentEvent +\nauthenticated scope", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:timeline", 390, 1300, 270, 110, "IncidentTimeline\nevent-time correlation\nlistener + service scope", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:diagnosis", 710, 1285, 350, 140, "IncidentDiagnosisPipeline\nbound profile + read-only runbook\nsuppression • hypotheses • gaps", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:diagnosis-result", 1110, 1300, 300, 110, "Attested DiagnosisResult\nAtomicDiagnosisLedger\nexact replay / conflict", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:remediation", 1460, 1285, 350, 140, "GovernedRemediationPipeline\ncommitted diagnosis + bound policy\nplanning only", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:pending-plan", 1860, 1300, 350, 110, "Immutable listener plan\n+ attested PENDING_APPROVAL\nno grant or execution", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("contracts:not-wired", 2260, 1300, 270, 110, "Not imported by\nCLI / Function /\ngeneric run path", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=15)
for identifier, start, end in [
    ("contracts:event-timeline", (340, 1355), (390, 1355)),
    ("contracts:timeline-diagnosis", (660, 1355), (710, 1355)),
    ("contracts:diagnosis-result-edge", (1060, 1355), (1110, 1355)),
    ("contracts:result-remediation", (1410, 1355), (1460, 1355)),
    ("contracts:remediation-pending", (1810, 1355), (1860, 1355)),
]:
    add_edge(identifier, [start, end], color=PURPLE, stroke_style="dashed")

add_box("contracts:persisted", 70, 1480, 300, 105, "Programmatic approval resume\npersisted PENDING_APPROVAL\nWorkflowResult", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:grant", 420, 1480, 270, 105, "Raw signed grant\nexact bindings • expiry\nnonce + key ID", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:resume", 740, 1480, 330, 105, "resume_with_approval\nreload + revalidate\nclaim fresh fencing epoch", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:gate", 1120, 1480, 300, 105, "ExecutionGate\ndefault deny\nconsume nonce + marker", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:forced", 1470, 1480, 300, 105, "Forced dry-run Executor\nlease fenced at boundary\nnever live mutation", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:verify-report", 1820, 1480, 300, 105, "Fixture Verifier + Reporter\npersist resumed result\nstill unresolved without telemetry", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("contracts:no-callback", 2170, 1480, 360, 105, "No current API Gateway/OIC callback\nNo CLI or Function route invokes resume", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=14)
for identifier, start, end in [
    ("contracts:persisted-grant", (370, 1532), (420, 1532)),
    ("contracts:grant-resume", (690, 1532), (740, 1532)),
    ("contracts:resume-gate", (1070, 1532), (1120, 1532)),
    ("contracts:gate-forced", (1420, 1532), (1470, 1532)),
    ("contracts:forced-verify", (1770, 1532), (1820, 1532)),
]:
    add_edge(identifier, [start, end], color=PURPLE, stroke_style="dashed")


# 4. Parallel PRD05 workflow.
add_band(
    "band:problem",
    1640,
    285,
    "4. Parallel PRD05 predictive reliability and problem-management workflow",
    "This path creates a non-incident candidate record. It is packaged but not imported by the CLI, Function handler, or generic orchestrator.",
    stroke=PURPLE,
    fill=PURPLE_FILL,
)
add_box("problem:forecast", 70, 1745, 300, 115, "Authenticated forecast\nOps Insights-shaped fixture\nfreshness • horizon • threshold", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("problem:corroboration", 410, 1745, 300, 115, "Independent corroboration\nDBM history in tests\npolicy-bound source", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("problem:occurrences", 750, 1745, 300, 115, "2+ closed occurrences\nauthenticated + committed\nsame scope + impact", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("problem:pipeline", 1120, 1728, 390, 150, "ForecastProblemPipeline\nvalidate freshness + coherence\nsemantic digest • replay • CAS\nzero action authority", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=15)
add_box("problem:candidate", 1580, 1745, 300, 115, "Candidate ProblemRecord\nimmutable version 1\nnon-incident recommendation", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("problem:lifecycle", 1920, 1745, 360, 115, "Human-reviewed lifecycle\nreviewed → accepted → scheduled\nmitigated / rejected", stroke=PURPLE, fill=PURPLE_FILL, stroke_style="dashed", font_size=14)
add_box("problem:not-wired", 2320, 1745, 210, 115, "No incident\nNo plan / grant\nNo action API", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=14)
add_edge(
    "problem:forecast-pipeline",
    [(370, 1802), (1080, 1802), (1080, 1770), (1120, 1770)],
    color=PURPLE,
    stroke_style="dashed",
)
for identifier, start, end in [
    ("problem:corroboration-pipeline", (710, 1802), (1120, 1802)),
    ("problem:occurrences-pipeline", (1050, 1802), (1120, 1835)),
    ("problem:pipeline-candidate", (1510, 1802), (1580, 1802)),
    ("problem:candidate-lifecycle", (1880, 1802), (1920, 1802)),
]:
    add_edge(identifier, [start, end], color=PURPLE, stroke_style="dashed")


# 5. Target-only services.
add_band(
    "band:target",
    1945,
    235,
    "5. Target OCI control plane — reference architecture only",
    "These services require environment-specific IAM, managed identity, durable state, deployment tests, and change approval before they can join the runtime.",
    stroke=ORANGE,
    fill=ORANGE_FILL,
)
add_box("target:evidence", 70, 2045, 540, 105, "Live evidence adapters\nMonitoring • APM • Log Analytics • DBM • Ops Insights\nResource Search • topology • service probes", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=14)
add_box("target:durable", 660, 2045, 540, 105, "Durable data boundaries\nOracle ADB • authoritative state + transactional outbox\nObject Storage • immutable content-addressed artifacts\nLog Analytics • derived redacted search/audit projection\nQueue + Streaming • transport only", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=13)
add_box("target:trust", 1250, 2045, 540, 105, "Managed trust boundaries\nAPI Gateway / OIC • Vault/KMS • authenticated DBA\nseparate Functions • IAM • restricted egress", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=14)
add_box("target:outcomes", 1840, 2045, 690, 105, "Live operational outcomes\ntyped database/compute mutation • compensation/rollback • independent recovery probes\nNotifications • Slack/email • service desk • durable ProblemRecord repository", stroke=ORANGE, fill=ORANGE_FILL, stroke_style="dotted", font_size=14)


# Footer.
add_box(
    "footer",
    60,
    2200,
    2480,
    48,
    "STATUS BOUNDARY • Solid green = currently invoked local path. Dashed purple = executable standalone/tested seam. Dotted orange = target-only OCI integration. Execution remains simulated; no workload mutation adapter is present.",
    stroke=ORANGE,
    fill=ORANGE_FILL,
    font_size=14,
)


def _svg_dash(style: str) -> str:
    if style == "dashed":
        return ' stroke-dasharray="10 8"'
    if style == "dotted":
        return ' stroke-dasharray="3 8"'
    return ""


def _svg_font(element: dict[str, Any]) -> str:
    return "Virgil, 'Comic Sans MS', sans-serif" if element.get("fontFamily") == 1 else "Arial, sans-serif"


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
        w = element["width"]
        h = element["height"]
        points = f"{x + w / 2:g},{y:g} {x + w:g},{y + h / 2:g} {x + w / 2:g},{y + h:g} {x:g},{y + h / 2:g}"
        return (
            f'<polygon points="{points}" fill="{element["backgroundColor"]}" '
            f'stroke="{element["strokeColor"]}" stroke-width="{element["strokeWidth"]}"'
            f'{dash} opacity="{opacity:g}"/>'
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
    marker = ' marker-end="url(#arrow-end)"' if element.get("endArrowhead") else ""
    return (
        f'<polyline points="{points}" fill="none" stroke="{element["strokeColor"]}" '
        f'stroke-width="{element["strokeWidth"]}" stroke-linecap="round" '
        f'stroke-linejoin="round"{dash}{marker}/>'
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
    path = OUT / "aiops-agent-end-to-end-workflow.excalidraw"
    path.write_text(json.dumps(payload, indent="\t", ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def write_svg() -> Path:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title desc">',
        '<title id="title">OCI AIOps Agent end-to-end components and workflow</title>',
        '<desc id="desc">Workflow diagram separating the actually wired local agent path, executable standalone PRD contracts, the parallel predictive problem path, and target-only OCI services.</desc>',
        '<defs><marker id="arrow-end" markerWidth="10" markerHeight="10" refX="8" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L0,8 L9,4 z" fill="context-stroke"/></marker></defs>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{BG}"/>',
    ]
    parts.extend(_svg_edge(element) for element in EDGES)
    parts.extend(_svg_shape(element) for element in SHAPES)
    parts.extend(_svg_text(element) for element in LABELS)
    parts.append("</svg>")
    path = OUT / "aiops-agent-end-to-end-workflow.svg"
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    return path


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    excalidraw_path = write_excalidraw()
    svg_path = write_svg()
    print(excalidraw_path)
    print(svg_path)


if __name__ == "__main__":
    main()
