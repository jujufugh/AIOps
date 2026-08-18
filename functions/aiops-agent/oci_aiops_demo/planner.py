from __future__ import annotations

from .models import Detection, RemediationPlan


class Planner:
    """Generates a candidate remediation plan for the detector output."""

    def create_plan(self, detection: Detection) -> RemediationPlan:
        if detection.classification == "database_recovery_signal":
            return RemediationPlan(
                action_id="plan-db-recovery-verification",
                action_type="verify_database_recovery",
                risk_level="low",
                requires_approval=False,
                summary="Correlate the cleared event to the original incident and verify service recovery.",
                steps=[
                    "Match resource identity and event name without the _CLEARED suffix.",
                    "Attach the recovery event to the existing incident timeline.",
                    "Run the incident-specific telemetry and connection verification contract.",
                    "Resolve only after the stabilization window passes.",
                ],
                expected_outcome="The original incident is updated with independently observed recovery evidence.",
                blast_radius="Read-only recovery verification.",
            )

        if detection.classification == "database_internal_error":
            return RemediationPlan(
                action_id="plan-db-internal-error-diagnostics",
                action_type="collect_database_incident_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Collect ADR/TFA incident evidence for the Oracle internal error without changing database state.",
                steps=[
                    "Capture the ORA signature, arguments, incident ID, trace references, and database identity.",
                    "Collect the bounded ADR/TFA diagnostic package and related alert-log window.",
                    "Correlate host pressure, database workload, recent changes, and recurrence history.",
                    "Prepare a critical incident and Oracle Support evidence summary.",
                ],
                expected_outcome="A support-ready diagnostic packet and evidence-linked incident are produced.",
                blast_radius="Read-only diagnostics for the affected database.",
            )

        if detection.classification == "database_listener_connection_failure":
            return RemediationPlan(
                action_id="plan-db-listener-diagnostics",
                action_type="collect_database_listener_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Determine whether the failure is listener state, service registration, network, or database availability.",
                steps=[
                    "Collect client/SCAN listener and service-registration state.",
                    "Correlate listener logs, application connection errors, APM traces, and network evidence.",
                    "Test a bounded connection probe from an approved location.",
                    "Generate a classified remediation recommendation without restarting a component.",
                ],
                expected_outcome="The connectivity failure domain is identified with a bounded next action.",
                blast_radius="Read-only listener and connectivity diagnostics.",
            )

        if detection.classification == "database_listener_down":
            return RemediationPlan(
                action_id="plan-db-listener-restart",
                action_type="restart_database_listener",
                risk_level="medium",
                requires_approval=True,
                summary="Capture listener/CRS evidence and restart only the affected listener through an approved runbook.",
                steps=[
                    "Confirm the down event was not caused by user action or planned maintenance.",
                    "Capture listener, service registration, CRS, and recent change evidence.",
                    "Validate resource identity, redundancy, approval, and restart allowlist.",
                    "Restart the affected listener and verify registration and application connectivity.",
                ],
                expected_outcome="The listener and registered services are healthy and connection errors stop.",
                blast_radius="One client or SCAN listener selected by the event resource identity.",
            )

        if detection.classification == "database_instance_crash":
            return RemediationPlan(
                action_id="plan-db-instance-recovery",
                action_type="recover_database_instance",
                risk_level="high",
                requires_approval=True,
                summary="Prepare a DBA-approved database instance recovery after preserving crash evidence.",
                steps=[
                    "Confirm the event was unexpected and identify database role and cluster topology.",
                    "Collect alert log, CRS, TFA, host, memory, storage, and recent-change evidence.",
                    "Validate the approved recovery runbook, resource identity, and expected role.",
                    "Recover the instance and verify open mode, services, connections, and workload health.",
                ],
                expected_outcome="The database returns in the expected role with stable application connectivity.",
                blast_radius="Affected database instance and its connected application services.",
            )

        if detection.classification == "database_archiver_hang":
            return RemediationPlan(
                action_id="plan-db-archiver-remediation",
                action_type="remediate_archiver_hang",
                risk_level="high",
                requires_approval=True,
                summary="Diagnose archive destination pressure and execute only an approved corrective runbook.",
                steps=[
                    "Collect archive destination, FRA, filesystem, Data Guard transport, and redo-rate evidence.",
                    "Preserve the alert-log and archiver error timeline.",
                    "Evaluate allowlisted capacity or destination recovery options and require DBA approval.",
                    "Execute the approved option and verify redo advances and backlog falls.",
                ],
                expected_outcome="Redo archives normally with healthy destinations and a declining backlog.",
                blast_radius="Archive destinations and recovery posture for the affected database.",
            )

        if detection.classification == "database_hang":
            return RemediationPlan(
                action_id="plan-db-hang-recovery",
                action_type="database_hang_recovery",
                risk_level="high",
                requires_approval=True,
                summary="Capture hang evidence before any DBA-approved disruptive recovery action.",
                steps=[
                    "Capture TFA hang analysis, blocking chains, active sessions, waits, and host I/O evidence.",
                    "Correlate business impact, cluster state, recent changes, and recurrence.",
                    "Generate bounded recovery options with explicit blast radius and rollback limits.",
                    "Execute only the approved action and verify responsiveness and business transactions.",
                ],
                expected_outcome="Database responsiveness and dependent transaction health return to target.",
                blast_radius="Affected database and dependent application transactions.",
            )

        if detection.classification in {"database_buffer_contention", "database_enqueue_contention"}:
            return RemediationPlan(
                action_id="plan-db-wait-diagnostics",
                action_type="collect_database_wait_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Collect time-weighted wait, session, SQL, blocker, and object evidence before recommending a change.",
                steps=[
                    "Measure delta wait time and affected active sessions against the workload baseline.",
                    "Collect SQL IDs, P1/P2/P3 parameters, blocking chains, and affected objects.",
                    "Correlate I/O, DBWR, application, and recent-change evidence.",
                    "Produce a DBA-facing diagnosis without killing sessions or changing configuration.",
                ],
                expected_outcome="The contention source and affected workload are identified without database mutation.",
                blast_radius="Read-only database performance diagnostics.",
            )

        if detection.classification == "database_capacity_limit":
            return RemediationPlan(
                action_id="plan-db-capacity-diagnostics",
                action_type="collect_database_capacity_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Diagnose session or process limit pressure and identify the responsible workload.",
                steps=[
                    "Collect current, maximum, and configured session/process utilization.",
                    "Correlate connection pools, inactive sessions, services, PDBs, and connection storms.",
                    "Project near-term capacity and identify leak or workload-growth evidence.",
                    "Prepare a recommendation; do not change limits or terminate sessions automatically.",
                ],
                expected_outcome="Operators receive an evidence-backed capacity or leak recommendation.",
                blast_radius="Read-only database capacity diagnostics.",
            )

        if detection.classification == "database_io_pressure":
            return RemediationPlan(
                action_id="plan-db-io-diagnostics",
                action_type="collect_database_io_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Correlate database I/O waits with SQL plans, objects, storage latency, and workload baseline.",
                steps=[
                    "Measure average and percentile wait latency plus DB-time impact.",
                    "Identify affected SQL, plans, objects, files, and workload type.",
                    "Correlate storage IOPS/throughput, cache behavior, and recent plan or deployment changes.",
                    "Produce tuning options without creating indexes or changing plans automatically.",
                ],
                expected_outcome="The I/O symptom is tied to workload, plan, object, or storage evidence.",
                blast_radius="Read-only database I/O diagnostics.",
            )

        if detection.classification == "compute_saturation":
            return RemediationPlan(
                action_id="plan-scale-compute-pool",
                action_type="scale_compute_pool",
                risk_level="medium",
                requires_approval=True,
                summary="Scale the affected stateless compute tier within approved limits after collecting diagnostics.",
                steps=[
                    "Collect related metrics, logs, traces, and recent change events.",
                    "Confirm the resource belongs to an approved stateless service tier.",
                    "Increase compute pool capacity or instance shape within policy limits.",
                    "Verify CPU, latency, and error rate return to normal range.",
                ],
                expected_outcome="Service latency and CPU saturation should fall below alarm threshold.",
                blast_radius="Affected application compute tier only.",
            )

        if detection.classification == "memory_pressure":
            return RemediationPlan(
                action_id="plan-restart-stateless-service",
                action_type="restart_stateless_service",
                risk_level="medium",
                requires_approval=True,
                summary="Restart or recycle the affected stateless service after diagnostics are captured.",
                steps=[
                    "Capture process memory, logs, and APM traces.",
                    "Confirm service is redundant and restart-safe.",
                    "Recycle the unhealthy instance or pod.",
                    "Verify memory pressure and error rate normalize.",
                ],
                expected_outcome="Memory usage drops and request success rate recovers.",
                blast_radius="Single service replica or compute instance.",
            )

        if detection.classification == "database_response_time":
            return RemediationPlan(
                action_id="plan-db-diagnostics",
                action_type="collect_database_diagnostics",
                risk_level="low",
                requires_approval=False,
                summary="Collect DBM and Operations Insights evidence and open a problem-management recommendation.",
                steps=[
                    "Collect top SQL, sessions, waits, and workload trend evidence.",
                    "Correlate APM database spans with DBM SQL diagnostics.",
                    "Prepare DBA-facing recommendation instead of changing database state automatically.",
                ],
                expected_outcome="A DBA-ready evidence packet is produced without risky database mutation.",
                blast_radius="Read-only diagnostic collection.",
            )

        if detection.classification == "security_anomaly":
            return RemediationPlan(
                action_id="plan-security-containment",
                action_type="security_containment_review",
                risk_level="high",
                requires_approval=True,
                summary="Prepare containment steps, require human approval, and attach Cloud Guard/log evidence.",
                steps=[
                    "Collect Cloud Guard, WAF, audit, and host evidence.",
                    "Identify affected resources and potential lateral movement.",
                    "Draft quarantine or policy update steps for approval.",
                ],
                expected_outcome="Security team receives a safe containment plan with evidence.",
                blast_radius="Potentially affected security domain; human approval required.",
            )

        return RemediationPlan(
            action_id="plan-diagnostics-only",
            action_type="collect_diagnostics",
            risk_level="low",
            requires_approval=False,
            summary="Collect additional evidence and create an incident summary for operator review.",
            steps=[
                "Collect metrics, logs, events, traces, SQL state, and topology context.",
                "Summarize likely impact and missing evidence.",
                "Open an incident record for human triage.",
            ],
            expected_outcome="Operators receive an evidence packet and recommended next action.",
            blast_radius="Read-only diagnostic collection.",
        )
