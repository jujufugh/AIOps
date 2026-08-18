# Source alignment

## OCTO observability demo

The `adibirzu/octo-observability-demo` repository provides the reference workload pattern:

- Multi-service application estate
- OCI APM traces and RUM
- OCI Logging and Logging Analytics
- OCI Monitoring metrics and alarms
- Service Connector Hub
- Stack Monitoring and database evidence
- Existing auto-remediator concept under `services/auto-remediator/`

This demo builds the AIOps agent loop that consumes those signals.

## OCI AIOps framework blog

The blog defines the operating model:

- Observability is the data foundation.
- Signals should include metrics, logs, events, traces, SQL data, and topology context.
- Alarms should route to the agent workflow, not only to humans.
- The agent loop includes collector, detector, planner, evaluator, executor, verifier.
- Human-in-the-loop governance is a design principle.
- Incident, problem, RCA, and knowledge feedback close the loop.

The codebase maps those ideas directly into package modules and runbook steps.

