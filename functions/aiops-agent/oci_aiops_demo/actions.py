from __future__ import annotations


# The evaluator may approve recommendation-only actions that no executor can run.
EVALUATOR_ALLOWED_ACTIONS = frozenset(
    {
        "collect_database_capacity_diagnostics",
        "collect_database_diagnostics",
        "collect_database_incident_diagnostics",
        "collect_database_io_diagnostics",
        "collect_database_listener_diagnostics",
        "collect_database_wait_diagnostics",
        "collect_diagnostics",
        "database_hang_recovery",
        "recommend_capacity_change",
        "recover_database_instance",
        "remediate_archiver_hang",
        "restart_database_listener",
        "restart_stateless_service",
        "scale_compute_pool",
        "security_containment_review",
        "verify_database_recovery",
    }
)

EVALUATOR_MUTATING_ACTIONS = frozenset(
    {
        "database_hang_recovery",
        "recover_database_instance",
        "remediate_archiver_hang",
        "restart_database_listener",
        "restart_stateless_service",
        "scale_compute_pool",
        "security_containment_review",
    }
)

# This is deliberately duplicated instead of derived from the evaluator set.
# Adding a planner/evaluator action must not expand executable capabilities.
EXECUTOR_READ_ONLY_ACTIONS = frozenset(
    {
        "collect_database_capacity_diagnostics",
        "collect_database_diagnostics",
        "collect_database_incident_diagnostics",
        "collect_database_io_diagnostics",
        "collect_database_listener_diagnostics",
        "collect_database_wait_diagnostics",
        "collect_diagnostics",
        "verify_database_recovery",
    }
)

EXECUTOR_MUTATING_ACTIONS = frozenset(
    {
        "database_hang_recovery",
        "recover_database_instance",
        "remediate_archiver_hang",
        "restart_database_listener",
        "restart_stateless_service",
        "scale_compute_pool",
        "security_containment_review",
    }
)

EXECUTOR_ALLOWED_ACTIONS = EXECUTOR_READ_ONLY_ACTIONS | EXECUTOR_MUTATING_ACTIONS
