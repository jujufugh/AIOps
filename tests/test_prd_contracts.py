from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRD_ROOT = ROOT / "docs" / "prds"

PRD_FILES = (
    "00-database-aiops-program.md",
    "01-database-signal-and-evidence-fabric.md",
    "02-exadata-log-intelligence-and-detection.md",
    "03-database-incident-detection-and-diagnosis.md",
    "04-governed-remediation-and-continuous-verification.md",
    "05-predictive-reliability-and-problem-management.md",
)
REQUIRED_ARTIFACTS = ("README.md",) + PRD_FILES
PRD_ID_RE = re.compile(r"\bPRD0[0-5]-REQ-\d{3}\b", re.IGNORECASE)
AC_ID_RE = re.compile(r"\bPRD0[0-5]-AC-\d{3}\b", re.IGNORECASE)
LOGICAL_CONTRACT_IDS = tuple(f"LC-{number:02d}" for number in range(1, 8))
LOGICAL_CONTRACT_NAMES = (
    "DatabaseTargetProfile",
    "EvidenceBundle",
    "LogDetectionEvent",
    "RemediationPlan",
    "ApprovalGrant",
    "VerificationResult",
    "ProblemRecord",
)
PRIMARY_JOURNEYS = (
    "Listener outage remediation",
    "FRA/archiver prevention and recovery",
    "SQL/wait diagnosis",
    "Exadata cell/ASM/CRS diagnosis and escalation",
)

COMMON_SECTIONS = (
    "Problem",
    "Business value",
    "Personas",
    "User journeys",
    "Scope",
    "Requirements",
    "Interfaces",
    "Failure modes",
    "Acceptance criteria",
    "Dependencies",
    "Success metrics",
    "Out of scope",
    "References",
)


def markdown_headings(markdown: str) -> set[str]:
    headings: set[str] = set()
    for line in markdown.splitlines():
        match = re.match(r"^\s*#{1,6}\s+(.+?)\s*$", line)
        if not match:
            continue
        heading = re.sub(r"^\d+[.)\-:]\s*", "", match.group(1))
        heading = re.sub(r"[^a-z0-9 ]+", " ", heading.lower())
        headings.add(" ".join(heading.split()))
    return headings


def requirement_definitions(markdown: str) -> list[str]:
    """Find IDs in requirement-shaped lines, excluding prose cross-references."""
    definitions: list[str] = []
    for line in markdown.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(("#", "-", "*", "|")) and "requirement" not in stripped.lower():
            continue
        definitions.extend(match.upper() for match in PRD_ID_RE.findall(line))
    return definitions


def acceptance_definitions(markdown: str) -> list[str]:
    definitions: list[str] = []
    for line in markdown.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(("#", "-", "*", "|")) and "acceptance" not in stripped.lower():
            continue
        definitions.extend(match.upper() for match in AC_ID_RE.findall(line))
    return definitions


def markdown_links(markdown: str) -> list[tuple[str, str]]:
    return re.findall(r"\[([^\]]+)\]\((https?://[^)]+)\)", markdown)


def parsed_json_blocks(markdown: str) -> list[dict[str, object]]:
    parsed: list[dict[str, object]] = []
    for block in re.findall(r"```json\s*\n(.*?)\n```", markdown, re.DOTALL):
        try:
            value = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            parsed.append(value)
    return parsed


def json_object_with_key(markdown: str, key: str) -> dict[str, object]:
    for value in parsed_json_blocks(markdown):
        if key in value:
            return value
    raise AssertionError(f"No valid JSON example contains {key!r}")


def pipe_enum_values(value: object) -> set[str]:
    if not isinstance(value, str):
        raise AssertionError(f"Expected a pipe-delimited string, got {type(value).__name__}")
    return {item.strip() for item in value.split("|")}


class PRDContractTests(unittest.TestCase):
    def load_prds(self) -> dict[str, str]:
        missing = [name for name in REQUIRED_ARTIFACTS if not (PRD_ROOT / name).is_file()]
        if missing:
            self.fail(
                "Missing required PRD artifacts under docs/prds: "
                + ", ".join(missing)
            )
        return {
            name: (PRD_ROOT / name).read_text(encoding="utf-8")
            for name in REQUIRED_ARTIFACTS
        }

    @staticmethod
    def corpus(prds: dict[str, str]) -> str:
        return "\n\n".join(prds.values())

    @staticmethod
    def contains_near(markdown: str, patterns: tuple[str, ...], distance: int = 450) -> bool:
        first = re.compile(patterns[0], re.IGNORECASE)
        compiled = [re.compile(pattern, re.IGNORECASE) for pattern in patterns[1:]]
        for match in first.finditer(markdown):
            window = markdown[max(0, match.start() - distance) : match.end() + distance]
            if all(pattern.search(window) for pattern in compiled):
                return True
        return False

    def test_required_prd_artifacts_exist(self) -> None:
        self.load_prds()

    def test_architecture_links_to_prd_program(self) -> None:
        prds = self.load_prds()
        architecture = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertRegex(architecture, r"(?i)\]\([^)]*prds/README\.md[^)]*\)")
        index = prds["README.md"]
        self.assertRegex(index, r"(?i)database[- ]first")
        for filename in PRD_FILES:
            self.assertIn(filename, index, f"PRD index does not link or name {filename}")

    def test_each_prd_has_common_contract_sections(self) -> None:
        prds = self.load_prds()
        for filename in PRD_FILES:
            headings = markdown_headings(prds[filename])
            for section in COMMON_SECTIONS:
                normalized = section.lower()
                self.assertTrue(
                    normalized in headings
                    or any(heading.startswith(normalized + " ") for heading in headings),
                    f"{filename} is missing common section {section!r}",
                )

    def test_requirement_ids_are_owned_once_and_use_prd_prefixes(self) -> None:
        prds = self.load_prds()
        definitions: list[str] = []
        for filename in PRD_FILES:
            expected_prefix = f"PRD{PRD_FILES.index(filename):02d}-"
            owned = requirement_definitions(prds[filename])
            self.assertTrue(owned, f"{filename} has no requirement definitions")
            for requirement_id in owned:
                self.assertTrue(
                    requirement_id.startswith(expected_prefix),
                    f"{requirement_id} is defined in the wrong PRD ({filename})",
                )
            definitions.extend(owned)

        counts = Counter(definitions)
        duplicates = sorted(requirement_id for requirement_id, count in counts.items() if count != 1)
        self.assertFalse(duplicates, f"Duplicate requirement definitions: {duplicates}")
        self.assertEqual(
            {requirement_id[:5] for requirement_id in definitions},
            {f"PRD{number:02d}" for number in range(6)},
        )

    def test_index_has_complete_traceability_table_without_untraced_ids(self) -> None:
        prds = self.load_prds()
        index = prds["README.md"]
        definitions = []
        for filename in PRD_FILES:
            definitions.extend(requirement_definitions(prds[filename]))
        definition_set = set(definitions)

        headings = list(re.finditer(r"^\s*#{1,6}\s+.*traceability.*$", index, re.IGNORECASE | re.MULTILINE))
        self.assertTrue(headings, "PRD index is missing a Traceability section")
        traceability = index[headings[0].start() :]
        table_lines = [line for line in traceability.splitlines() if "|" in line]
        self.assertGreaterEqual(len(table_lines), 2, "Traceability section has no Markdown table")
        header = [cell.strip().lower() for cell in table_lines[0].strip().strip("|").split("|")]

        def column_index(*terms: str) -> int:
            for index, cell in enumerate(header):
                if all(term in cell for term in terms):
                    return index
            self.fail(f"Traceability table is missing a {' '.join(terms)} column")

        requirement_column = column_index("requirement")
        phase_column = column_index("architecture", "phase")
        service_column = column_index("oci", "service")
        journey_column = column_index("journey")
        acceptance_column = column_index("acceptance", "test")
        owner_column = column_index("owning", "prd")

        traced: list[str] = []
        acceptance_definitions_by_id = {
            acceptance_id
            for filename in PRD_FILES
            for acceptance_id in acceptance_definitions(prds[filename])
        }
        for row in table_lines[2:]:
            cells = [cell.strip() for cell in row.strip().strip("|").split("|")]
            if len(cells) <= max(
                requirement_column,
                phase_column,
                service_column,
                journey_column,
                acceptance_column,
                owner_column,
            ):
                continue
            row_ids = [match.upper() for match in PRD_ID_RE.findall(cells[requirement_column])]
            for requirement_id in row_ids:
                traced.append(requirement_id)
                for column, label in (
                    (phase_column, "architecture phase"),
                    (service_column, "OCI service"),
                    (journey_column, "user journey"),
                    (acceptance_column, "acceptance test"),
                    (owner_column, "owning PRD"),
                ):
                    self.assertTrue(cells[column], f"{requirement_id} has no {label} mapping")
                self.assertRegex(cells[phase_column], r"(?i)\bPhase [1-4]\b")
                self.assertRegex(cells[owner_column], rf"(?i)(?:PRD{requirement_id[3:5]}\b|\b{requirement_id[3:5]}[-_])")
                journey_names = {name.strip() for name in cells[journey_column].split(";")}
                allowed_journeys = set(PRIMARY_JOURNEYS) | {"All primary journeys"}
                self.assertLessEqual(
                    journey_names,
                    allowed_journeys,
                    f"{requirement_id} maps to a noncanonical journey: {sorted(journey_names)}",
                )
                mapped_acceptance = {
                    match.upper() for match in AC_ID_RE.findall(cells[acceptance_column])
                }
                self.assertTrue(
                    mapped_acceptance,
                    f"{requirement_id} does not map to a concrete acceptance ID",
                )
                self.assertTrue(
                    mapped_acceptance <= acceptance_definitions_by_id,
                    f"{requirement_id} maps to undefined acceptance IDs: "
                    f"{sorted(mapped_acceptance - acceptance_definitions_by_id)}",
                )

        self.assertEqual(set(traced), definition_set, "Traceability table has untraced or missing requirement IDs")
        self.assertFalse(
            [requirement_id for requirement_id, count in Counter(traced).items() if count != 1],
            "Traceability table contains duplicate requirement IDs",
        )

    def test_phase_vocabulary_is_phase_one_through_four(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertNotRegex(corpus, r"(?i)\bSection\s+[1-4]\b")
        for phase in range(1, 5):
            self.assertRegex(corpus, rf"(?i)\bPhase {phase}\b")

    def test_database_first_scope_and_capability_gate_are_explicit(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertRegex(corpus, r"(?i)database[- ]first")
        self.assertRegex(corpus, r"(?i)ExaDB-D")
        self.assertTrue(
            self.contains_near(corpus, (r"ExaDB-D", r"primary")),
            "ExaDB-D is not identified as the primary target",
        )
        self.assertTrue(
            self.contains_near(corpus, (r"Base Database", r"compatib")),
            "Base Database compatibility is not explicit",
        )
        self.assertTrue(
            self.contains_near(corpus, (r"Database Management", r"Full", r"capabil")),
            "Database Management Full capability gate is not explicit",
        )

    def test_signal_and_log_analytics_boundaries_are_contractual(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"(?:Operations Insights|OPSI)", r"(?:not|never|cannot|does not|is not)", r"(?:immediate|outage|trigger)"),
                distance=650,
            ),
            "Operations Insights must not be an immediate outage trigger",
        )
        self.assertRegex(corpus, r"(?i)Log Analytics")
        for dimension in ("source", "entity", "parser", "freshness", "deployment coverage"):
            self.assertRegex(corpus, rf"(?i)\b{dimension}\b", f"Missing Log Analytics {dimension} classification")
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"Log Analytics", r"(?:classification|classified|coverage)"),
                distance=2500,
            ),
            "Log Analytics coverage must be classified",
        )
        self.assertNotRegex(
            corpus,
            r"(?i)\b(?:capture|collect|ingest)\s+all\s+(?:of\s+the\s+)?Exadata\s+logs\b",
            "The PRDs must use a deployment-tested coverage matrix, not promise all Exadata logs",
        )

    def test_exadata_log_sources_and_detection_route_are_concrete(self) -> None:
        prds = self.load_prds()
        log_prd = prds["02-exadata-log-intelligence-and-detection.md"]
        source_ids = (
            "DBAlertLogSource",
            "DBAttentionLogSource",
            "DBTraceLogSource",
            "DBIncidentDumpSource",
            "TNSAlertLogSource",
            "TNSTraceLogSource",
            "ASMDBAlertLogSource",
            "ASMDBTraceLogSource",
            "CRSDLogSource",
            "CRSAlertLogSource",
            "CRSDiskmonLogSource",
            "LinuxExadataCellAlertlogSource",
            "LinuxExadataMSlogSource",
            "LinuxExadataMSTracelogSource",
        )
        for source_id in source_ids:
            self.assertIn(source_id, log_prd, f"Missing Oracle-defined source {source_id}")
        self.assertTrue(
            self.contains_near(
                log_prd,
                (r"Log Analytics", r"Monitoring", r"alarm", r"Streaming", r"Notifications"),
                distance=1200,
            ),
            "Detection route must cover Log Analytics -> Monitoring alarm -> Streaming and Notifications",
        )

    def test_log_ingestion_search_and_normalized_event_contracts(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertTrue(
            self.contains_near(
                corpus,
                (
                    r"Log Analytics",
                    r"ingest(?:ion|ed)?",
                    r"(?:within|under|less than|<=?)\s*(?:five|5)[ -]?minutes?|(?:five|5)[ -]?minute\s+(?:detection|target|SLO)",
                ),
                distance=700,
            ),
            "Log Analytics detection must be within five minutes of ingestion",
        )
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"scheduled searches?", r"(?:every|each|each)\s*(?:five|5)\s*minutes?", r"late[- ]arrival", r"overlap"),
                distance=900,
            ),
            "Scheduled searches need five-minute cadence and late-arrival overlap",
        )

        normalized = self.corpus(prds)
        self.assertTrue(
            self.contains_near(
                normalized,
                (
                    r"normalized log event",
                    r"(?:(?:exclude|omit|never|without|not included|does not include).{0,120}raw log bod(?:y|ies)|raw log bod(?:y|ies).{0,120}(?:exclude|omit|never|without|not included|does not include))",
                ),
                distance=700,
            ),
            "Normalized log events must exclude raw log bodies",
        )
        for field in (
            r"entity",
            r"source",
            r"(?:rule|query)",
            r"version",
            r"event[- ]time",
            r"ingest[- ]time",
            r"signature",
            r"evidence[- ]ref(?:erence)?",
        ):
            self.assertRegex(normalized, rf"(?i)\b{field}\b", f"Normalized log event lacks {field}")

    def test_governed_execution_and_uncertainty_rules_are_explicit(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"mutating action", r"(?:signed|signature)", r"scoped", r"(?:expiring|expiry)", r"DBA approval"),
                distance=700,
            ),
            "Every mutating action needs signed, scoped, expiring DBA approval",
        )
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"generic SQL", r"shell", r"(?:prohibit|forbid|not allowed|never|deny|disallow)"),
                distance=500,
            ),
            "Generic SQL and shell execution must be prohibited",
        )
        self.assertTrue(
            self.contains_near(corpus, (r"stabilization", r"(?:five|5)\s*minutes?|300\s*seconds?"), distance=500),
            "The verification contract must require five-minute stabilization",
        )
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"(?:(?:stale|missing)(?:\s+or\s+|\s+and\s+)?(?:stale|missing)?\s*telemetry)", r"inconclusive"),
                distance=500,
            ),
            "Stale or missing telemetry must be inconclusive",
        )
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"(?:duplicate|late)[^\n.]{0,100}(?:event|arrival)", r"(?:cannot|must not|never|prevent|idempot)", r"repeat execution"),
                distance=650,
            ),
            "Duplicate or late events must not repeat execution",
        )

    def test_weak_evidence_can_never_resolve_an_incident(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        for weak_signal in ("dry-run", "successful API", "function invocation", "action accepted"):
            self.assertTrue(
                self.contains_near(
                    corpus,
                    (weak_signal, r"(?:cannot|must not|never|is not|does not)", r"(?:resolve|resolution|recovery evidence)"),
                    distance=650,
                ),
                f"The PRDs do not reject {weak_signal!r} as standalone resolution evidence",
            )

    def test_capability_status_and_source_latency_are_truthful(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        for status in ("implemented", "deployment-ready", "target-only"):
            self.assertRegex(corpus, rf"(?i)\b{re.escape(status)}\b")
        self.assertRegex(corpus, r"(?i)oracle_oci_database")
        self.assertTrue(
            self.contains_near(corpus, (r"Database Management", r"alarm", r"5 minutes or greater"), distance=800),
            "Database Management alarm intervals must respect the documented five-minute minimum",
        )
        self.assertTrue(
            self.contains_near(
                corpus,
                (r"SQL Insights", r"30 minutes", r"daily", r"(?:not|never|cannot|is not)", r"immediate"),
                distance=900,
            ),
            "SQL Insights latency must prevent its use as an immediate incident trigger",
        )

    def test_index_references_all_seven_logical_contracts(self) -> None:
        prds = self.load_prds()
        index = prds["README.md"]
        for contract_id in LOGICAL_CONTRACT_IDS:
            self.assertRegex(
                index,
                rf"(?i)\b{re.escape(contract_id)}\b|\bLogical Contract\s+{contract_id[-2:]}\b",
                f"PRD index does not reference logical contract {contract_id}",
            )
        for contract_name in LOGICAL_CONTRACT_NAMES:
            self.assertIn(contract_name, index, f"PRD index does not name {contract_name}")

    def test_evidence_bundle_refinement_preserves_the_canonical_contract(self) -> None:
        prds = self.load_prds()
        base = json_object_with_key(
            prds["01-database-signal-and-evidence-fabric.md"], "bundleId"
        )
        diagnosis = json_object_with_key(
            prds["03-database-incident-detection-and-diagnosis.md"], "bundleId"
        )
        self.assertLessEqual(set(base), set(diagnosis))
        self.assertEqual(base["schemaVersion"], "1.0")
        self.assertEqual(diagnosis["schemaVersion"], "1.1")
        self.assertIn("diagnosis", diagnosis)
        self.assertIsInstance(base["evidence"], list)
        self.assertIsInstance(diagnosis["evidence"], list)
        base_evidence = base["evidence"][0]
        diagnosis_evidence = diagnosis["evidence"][0]
        self.assertIsInstance(base_evidence, dict)
        self.assertIsInstance(diagnosis_evidence, dict)
        self.assertLessEqual(set(base_evidence), set(diagnosis_evidence))

    def test_database_event_schema_is_an_additive_architecture_extension(self) -> None:
        prds = self.load_prds()
        architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
        base = json_object_with_key(architecture, "eventId")
        database_event = json_object_with_key(
            prds["03-database-incident-detection-and-diagnosis.md"], "eventId"
        )
        self.assertLessEqual(set(base), set(database_event))
        self.assertEqual(base["schemaVersion"], "1.0")
        self.assertEqual(database_event["schemaVersion"], "1.1")
        self.assertIn("ingestedAt", database_event)
        self.assertNotIn("evidenceRef", database_event)
        for field in ("source", "signalType"):
            self.assertLessEqual(
                pipe_enum_values(base[field]),
                pipe_enum_values(database_event[field]),
                f"Database event v1.1 narrows the architecture v1.0 {field} domain",
            )

    def test_primary_journey_names_are_canonical_across_the_program(self) -> None:
        prds = self.load_prds()
        for filename in (
            "README.md",
            "00-database-aiops-program.md",
            "01-database-signal-and-evidence-fabric.md",
            "03-database-incident-detection-and-diagnosis.md",
        ):
            for journey in PRIMARY_JOURNEYS:
                self.assertIn(journey, prds[filename], f"{filename} renames {journey!r}")

    def test_required_and_optional_evidence_have_distinct_failure_semantics(self) -> None:
        prds = self.load_prds()
        corpus = "\n".join(
            prds[name]
            for name in (
                "00-database-aiops-program.md",
                "01-database-signal-and-evidence-fabric.md",
                "02-exadata-log-intelligence-and-detection.md",
                "03-database-incident-detection-and-diagnosis.md",
                "04-governed-remediation-and-continuous-verification.md",
            )
        )
        self.assertGreaterEqual(corpus.count("requiredEvidenceProfile"), 3)
        self.assertRegex(corpus, r"(?is)stale or missing required.{0,180}inconclusive")
        self.assertRegex(
            corpus,
            r"(?is)(?:optional enrichment|optional_enrichment).{0,260}(?:does not|shall not) block",
        )
        self.assertRegex(
            corpus,
            r"(?is)(?:cannot|shall not) (?:be )?(?:replace(?:d)? or )?weaken(?:ed)?",
        )
        self.assertNotIn(
            "stale or missing evidence must be insufficient",
            prds["03-database-incident-detection-and-diagnosis.md"].lower(),
        )
        self.assertNotIn(
            "| stale or missing source |",
            prds["03-database-incident-detection-and-diagnosis.md"].lower(),
        )
        self.assertNotIn(
            "| missing, stale, or contradictory telemetry |",
            prds["04-governed-remediation-and-continuous-verification.md"].lower(),
        )
        self.assertNotIn(
            "| missing, stale, or unclassified evidence |",
            prds["00-database-aiops-program.md"].lower(),
        )

    def test_evidence_profile_is_bound_to_plan_approval_and_verification(self) -> None:
        prds = self.load_prds()
        governance = prds["04-governed-remediation-and-continuous-verification.md"]
        plan = json_object_with_key(governance, "planId")
        grant = json_object_with_key(governance, "nonce")
        verification = json_object_with_key(governance, "status")
        for contract in (plan, grant):
            self.assertIn("requiredEvidenceProfile", contract)
            self.assertIn("requiredEvidenceProfileDigest", contract)
        self.assertIn("required_evidence_profile", verification)
        self.assertIn("required_evidence_profile_digest", verification)
        diagnosis = " ".join(
            prds["03-database-incident-detection-and-diagnosis.md"].split()
        )
        normalized_governance = " ".join(governance.split())
        self.assertIn(
            "Before diagnostic evidence collection, the evidence correlator selects and binds",
            diagnosis,
        )
        self.assertIn(
            "Before diagnostic evidence collection and planning, the evidence correlator SHALL select and bind",
            normalized_governance,
        )
        self.assertRegex(
            normalized_governance,
            r"planner and evaluator SHALL validate the same profile ID and digest",
        )
        self.assertNotIn("The evaluator selects the profile before approval", governance)

    def test_plan_digest_and_approval_signature_are_non_recursive(self) -> None:
        prds = self.load_prds()
        governance = prds["04-governed-remediation-and-continuous-verification.md"]
        normalized = " ".join(governance.split())
        plan = json_object_with_key(governance, "planId")
        grant = json_object_with_key(governance, "nonce")

        self.assertEqual(plan["schemaVersion"], "1.0")
        self.assertEqual(plan["canonicalization"], "RFC8785")
        self.assertEqual(plan["digestAlgorithm"], "SHA-256")
        self.assertRegex(
            normalized,
            r"planDigest.*?RFC 8785.*?omitting only `planDigest`",
        )

        self.assertEqual(grant["schemaVersion"], "1.0")
        self.assertEqual(grant["canonicalization"], "RFC8785")
        self.assertEqual(grant["signatureAlgorithm"], "HMAC-SHA-256-LOCAL-ONLY")
        self.assertEqual(grant["signatureMessageType"], "RAW")
        self.assertEqual(grant["signingKeyId"], "local-test-key-v1")
        self.assertEqual(plan["incidentId"], grant["incidentId"])
        self.assertEqual(plan["planDigest"], grant["planDigest"])
        self.assertEqual(plan["actionType"], grant["actionType"])
        self.assertEqual(plan["parameters"], grant["parameters"])
        self.assertEqual(plan["target"]["resourceId"], grant["targetResourceId"])
        self.assertEqual(plan["target"]["tenancyId"], grant["tenancyId"])
        self.assertEqual(plan["target"]["compartmentId"], grant["compartmentId"])
        self.assertEqual(plan["policyVersion"], grant["policyVersion"])
        self.assertEqual(
            plan["requiredEvidenceProfile"], grant["requiredEvidenceProfile"]
        )
        self.assertEqual(
            plan["requiredEvidenceProfileDigest"],
            grant["requiredEvidenceProfileDigest"],
        )
        self.assertIn("signature input omits only the `signature` field", normalized)
        self.assertRegex(
            normalized,
            r"parametersDigest.*?SHA-256 digest of the RFC 8785 canonical UTF-8 `parameters` object",
        )
        self.assertNotIn(
            "The signature covers the canonical serialization of every field below",
            governance,
        )

    def test_all_logical_contracts_have_schema_versions_and_evolution_rules(self) -> None:
        prds = self.load_prds()
        contracts = (
            json_object_with_key(
                prds["01-database-signal-and-evidence-fabric.md"], "profileId"
            )["schemaVersion"],
            json_object_with_key(
                prds["01-database-signal-and-evidence-fabric.md"], "bundleId"
            )["schemaVersion"],
            json_object_with_key(
                prds["02-exadata-log-intelligence-and-detection.md"], "ruleOrQuery"
            )["schemaVersion"],
            json_object_with_key(
                prds["04-governed-remediation-and-continuous-verification.md"], "planId"
            )["schemaVersion"],
            json_object_with_key(
                prds["04-governed-remediation-and-continuous-verification.md"], "nonce"
            )["schemaVersion"],
            json_object_with_key(
                prds["04-governed-remediation-and-continuous-verification.md"], "status"
            )["schema_version"],
            json_object_with_key(
                prds["05-predictive-reliability-and-problem-management.md"], "problemId"
            )["schemaVersion"],
        )
        self.assertEqual(contracts, ("1.0",) * len(LOGICAL_CONTRACT_IDS))

        index = " ".join(prds["README.md"].split())
        for rule in (
            "Adding an optional field or a value to an explicitly extensible domain requires a minor version",
            "narrowing an allowed value domain requires a major version",
            "Consumers reject unsupported major versions",
            "preserve unknown optional fields",
            "recordVersion` do not replace the schema version",
        ):
            self.assertIn(rule, index)

    def test_exadb_d_has_a_typed_executor_boundary(self) -> None:
        catalog = (ROOT / "docs" / "FUNCTION-CATALOG.md").read_text(encoding="utf-8")
        executor_line = next(
            line for line in catalog.splitlines() if "`database-action-executor`" in line
        )
        self.assertIn("Exadata Database Service on Dedicated Infrastructure", executor_line)
        self.assertRegex(executor_line, r"(?i)typed")
        self.assertRegex(executor_line, r"(?i)generic SQL")
        self.assertRegex(executor_line, r"(?i)shell")

    def test_phase_names_match_the_reference_architecture(self) -> None:
        root_readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Detection and triggering", root_readme)
        self.assertIn("Incident and problem management", root_readme)
        self.assertNotIn("Triggering and orchestration", root_readme)
        self.assertNotIn("Resolution and problem management", root_readme)

    def test_known_cross_phase_requirements_map_every_affected_phase(self) -> None:
        index = (PRD_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("| PRD01-REQ-010 | Phase 1; Phase 3 |", index)
        self.assertIn("| PRD02-REQ-011 | Phase 1; Phase 2 |", index)
        self.assertIn("| PRD03-REQ-003 | Phase 2; Phase 3; Phase 4 |", index)

    def test_base_database_fallback_uses_the_bound_health_source(self) -> None:
        diagnosis = (PRD_ROOT / PRD_FILES[3]).read_text(encoding="utf-8")
        governance = (PRD_ROOT / PRD_FILES[4]).read_text(encoding="utf-8")
        opening = "\n".join(diagnosis.splitlines()[:30])
        self.assertRegex(
            opening,
            r"(?is)Base Database.{0,260}Database Management Full or a policy-tested.{0,100}provider-health fallback",
        )
        self.assertNotIn(
            "Base Database must remain compatible where the required source, Database Management Full capability",
            diagnosis,
        )
        self.assertRegex(
            diagnosis,
            r"(?is)Base Database profile.{0,220}approved.{0,120}provider-health fallback.{0,220}equivalent evidence",
        )
        self.assertRegex(
            diagnosis,
            r"(?is)ineligible when the health source named by the bound profile.{0,180}required source.{0,120}unavailable",
        )
        self.assertRegex(
            governance,
            r"(?is)Base Database target.{0,180}provider-health fallback.{0,180}equivalent current health",
        )

    def test_ops_insights_and_sql_insights_keep_distinct_freshness_contracts(self) -> None:
        diagnosis = (PRD_ROOT / PRD_FILES[3]).read_text(encoding="utf-8")
        self.assertIn("**Ops Insights:**", diagnosis)
        self.assertIn("**SQL Insights:**", diagnosis)
        self.assertNotIn("Their 30-minute collection", diagnosis)
        self.assertRegex(
            diagnosis,
            r"(?is)Ops Insights:.{0,400}DataFlowDelayInHrs.{0,300}never.{0,120}immediate outage",
        )
        self.assertRegex(
            diagnosis,
            r"(?is)SQL Insights:.{0,250}30 minutes.{0,200}daily.{0,200}never.{0,120}immediate outage",
        )

    def test_problem_record_example_satisfies_its_required_fields(self) -> None:
        prds = self.load_prds()
        problem_prd = prds["05-predictive-reliability-and-problem-management.md"]
        problem = json_object_with_key(problem_prd, "problemId")
        required = {
            "schemaVersion",
            "problemId",
            "recordVersion",
            "status",
            "title",
            "resourceScope",
            "service",
            "recurrenceSignature",
            "recurrenceSignatureVersion",
            "impact",
            "firstSeen",
            "lastSeen",
            "linkedIncidentIds",
            "evidenceRefs",
            "causalHypothesis",
            "causalConfidence",
            "counterevidence",
            "knownError",
            "remediationRecommendations",
            "preventionRecommendations",
            "owner",
            "slo",
            "reviewDueAt",
            "scheduledChangeRefs",
            "verification",
            "createdBy",
            "reviewedBy",
            "approvedAt",
            "policyVersions",
        }
        self.assertLessEqual(required, set(problem))
        self.assertRegex(problem_prd, r"(?i)100% of mitigated problems have verification")
        self.assertNotIn("daily Ops Insights fixtures", prds["03-database-incident-detection-and-diagnosis.md"])

    def test_supporting_signal_catalog_covers_the_exadata_journey(self) -> None:
        catalog = (ROOT / "docs" / "SIGNAL-CATALOG.md").read_text(encoding="utf-8")
        self.assertIn("## Exadata cell, ASM, and CRS signals", catalog)
        for signal in ("ASM disk group", "CRS or Clusterware", "Exadata cell"):
            self.assertIn(signal, catalog)

    def test_customer_readme_keeps_a_concise_safety_boundary(self) -> None:
        root_readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("deterministic local simulation", root_readme.lower())
        self.assertIn("never calls an OCI mutation API", root_readme)
        self.assertRegex(
            root_readme,
            r"(?i)\]\(docs/DEPLOYMENT-HANDOFF\.md\)",
        )
        for heading in (
            "## Business Value",
            "## Quick Start",
            "## Reference Architecture",
            "## How to Use This Demo",
        ):
            self.assertIn(heading, root_readme)
        for internal_heading in (
            "## Demo Storyline",
            "## Implementation Status",
            "## Integration Roadmap",
        ):
            self.assertNotIn(internal_heading, root_readme)

    def test_detailed_live_enablement_boundaries_remain_in_prd04(self) -> None:
        prds = self.load_prds()
        governance = prds["04-governed-remediation-and-continuous-verification.md"]
        for phrase in (
            "300-second",
            "simulation-only",
            "managed signing",
            "separate identities",
            "restricted egress",
            "authenticated durable adapters",
            "live evidence collectors",
        ):
            self.assertIn(phrase.lower(), governance.lower())
        self.assertRegex(governance, r"(?i)canonical profiles.*300-second")
        self.assertRegex(governance, r"(?i)live OCI evidence adapters are not implemented")

    def test_local_markdown_links_resolve(self) -> None:
        prds = self.load_prds()
        for filename, markdown in prds.items():
            for target in re.findall(r"\[[^\]]+\]\((?!https?://|#)([^)]+)\)", markdown):
                path_part = target.split("#", 1)[0]
                if not path_part:
                    continue
                resolved = (PRD_ROOT / filename).parent / path_part
                self.assertTrue(resolved.resolve().exists(), f"Broken local link in {filename}: {target}")

    def test_primary_journeys_and_traceable_acceptance_are_present(self) -> None:
        prds = self.load_prds()
        corpus = self.corpus(prds)
        self.assertRegex(corpus, r"(?i)primary\s+(?:user\s+)?journeys?")
        self.assertRegex(corpus, r"(?i)User journeys")
        self.assertRegex(corpus, r"(?i)database.{0,120}(?:incident|outage|failure)")
        self.assertRegex(corpus, r"(?i)Log Analytics.{0,180}(?:freshness|coverage|detection)")
        self.assertRegex(corpus, r"(?i)predictive.{0,160}(?:reliability|problem management)")

    def test_references_include_required_oracle_documentation(self) -> None:
        prds = self.load_prds()
        links = markdown_links(self.corpus(prds))
        oracle_links = {(label.strip(), url.rstrip(".,")) for label, url in links if "docs.oracle.com" in url.lower()}
        self.assertGreaterEqual(len({url for _, url in oracle_links}), 6, "Add the required Oracle documentation links")
        required_labels = (
            r"Database Management",
            r"Log(?:ging)? Analytics",
            r"Base Database",
            r"Functions",
            r"Queue",
            r"Events",
        )
        for label_pattern in required_labels:
            self.assertTrue(
                any(re.search(label_pattern, label, re.IGNORECASE) for label, _ in oracle_links),
                f"Missing Oracle documentation link labeled {label_pattern}",
            )


if __name__ == "__main__":
    unittest.main()
