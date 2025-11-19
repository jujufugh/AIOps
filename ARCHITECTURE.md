# OCI AIOps Architecture

## Overview

The OCI AIOps solution provides automated detection and remediation of infrastructure issues using a comprehensive integration of Oracle Cloud Infrastructure services.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         OCI Infrastructure Layer                         │
│                                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐│
│  │   Compute    │  │   Database   │  │   Network    │  │   Storage   ││
│  │  Instances   │  │   Services   │  │  Resources   │  │  Resources  ││
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └──────┬──────┘│
│         │                 │                 │                 │        │
│         └─────────────────┴─────────────────┴─────────────────┘        │
│                                    │                                    │
└────────────────────────────────────┼────────────────────────────────────┘
                                     │
                                     │ Metrics, Logs, Events
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         Observability Layer                              │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │              OCI Monitoring (Metrics Collection)                  │  │
│  │  • Compute Agent Metrics    • Database Metrics                    │  │
│  │  • Network Metrics          • Custom Metrics                      │  │
│  └────────────────────┬─────────────────────────────────────────────┘  │
│                       │                                                 │
│  ┌────────────────────▼─────────────────────────────────────────────┐  │
│  │              OCI Log Analytics (Log Collection)                   │  │
│  │  • VCN Flow Logs            • Function Logs                       │  │
│  │  • Audit Logs               • Application Logs                    │  │
│  └────────────────────┬─────────────────────────────────────────────┘  │
│                       │                                                 │
└───────────────────────┼─────────────────────────────────────────────────┘
                        │
                        │ Telemetry Data
                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      Service Connector Hub Layer                         │
│                                                                          │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐        │
│  │ Audit Logs →    │  │ Flow Logs →     │  │ Metrics →       │        │
│  │ Stream          │  │ Log Analytics   │  │ Stream          │        │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘        │
│  ┌─────────────────┐  ┌─────────────────┐                             │
│  │ Function Logs → │  │ Remediation →   │                             │
│  │ Log Analytics   │  │ Object Storage  │                             │
│  └─────────────────┘  └─────────────────┘                             │
│                                                                          │
└────────────────────────┬────────────────────────────────────────────────┘
                         │
                         │ Routed Data
                         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         Streaming Layer                                  │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │              OCI Streaming (Real-time Processing)                 │  │
│  │  • Telemetry Stream (3 partitions, 24h retention)                 │  │
│  │  • Alarm Stream (3 partitions, 24h retention)                     │  │
│  │  • Remediation Stream (1 partition, 72h retention)                │  │
│  └────────────────────┬─────────────────────────────────────────────┘  │
│                       │                                                 │
└───────────────────────┼─────────────────────────────────────────────────┘
                        │
                        │ Stream Data
                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         Detection Layer                                  │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                  OCI Alarms (11 Pre-configured)                   │  │
│  │  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐     │  │
│  │  │ Compute Alarms │  │ Database Alarms│  │ Network Alarms │     │  │
│  │  │ • High CPU     │  │ • High CPU     │  │ • Unhealthy LB │     │  │
│  │  │ • High Memory  │  │ • High Conns   │  │ • Packet Loss  │     │  │
│  │  │ • High Disk    │  │ • High Storage │  │ • Latency      │     │  │
│  │  │ • Inst Down    │  │ • DB Down      │  │ • Sec Violations│    │  │
│  │  └────────────────┘  └────────────────┘  └────────────────┘     │  │
│  │  ┌────────────────┐  ┌────────────────┐                          │  │
│  │  │ Function Alarms│  │ Cost Alarms    │                          │  │
│  │  │ • Error Rate   │  │ • Cost Anomaly │                          │  │
│  │  │ • API 5xx      │  │ • Idle Resources│                         │  │
│  │  └────────────────┘  └────────────────┘                          │  │
│  └────────────────────┬─────────────────────────────────────────────┘  │
│                       │                                                 │
└───────────────────────┼─────────────────────────────────────────────────┘
                        │
                        │ Alarm Notifications
                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      Notification Layer                                  │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │           OCI Notifications (Topic-based Routing)                 │  │
│  │  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐     │  │
│  │  │ Critical Topic │  │ Warning Topic  │  │  Info Topic    │     │  │
│  │  │ • Email        │  │ • Slack        │  │ • Log Only     │     │  │
│  │  │ • Functions    │  │ • Functions    │  │ • Functions    │     │  │
│  │  │ • Stream       │  │ • Stream       │  │                │     │  │
│  │  └────────────────┘  └────────────────┘  └────────────────┘     │  │
│  └────────────────────┬─────────────────────────────────────────────┘  │
│                       │                                                 │
└───────────────────────┼─────────────────────────────────────────────────┘
                        │
                        │ Function Invocations
                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      Remediation Layer                                   │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                 OCI Functions (6 Functions)                       │  │
│  │                                                                    │  │
│  │  ┌──────────────────────────────────────────────────────────┐    │  │
│  │  │        Remediation Orchestrator (Entry Point)            │    │  │
│  │  │  • Parses alarm notifications                             │    │  │
│  │  │  • Routes to appropriate remediation function            │    │  │
│  │  │  • Manages remediation workflow                          │    │  │
│  │  └────────────┬──────────────────────────────────────────────┘   │  │
│  │               │                                                   │  │
│  │               ├─────────────────┬──────────────┬─────────────┐   │  │
│  │               │                 │              │             │   │  │
│  │  ┌────────────▼───────┐  ┌──────▼─────┐  ┌────▼────┐  ┌────▼────┐ │
│  │  │ Compute            │  │ Database   │  │ Network │  │  Cost   │ │
│  │  │ Remediation        │  │ Remediation│  │Remediat'│  │ Optimiz'│ │
│  │  │ • Restart instance │  │ • Enable   │  │• Drain  │  │• Shutdown│ │
│  │  │ • Scale up/down    │  │   autoscale│  │  backends│ │  idle   │ │
│  │  │ • Disk cleanup     │  │ • Kill idle│  │• Fix sec│  │• Delete │ │
│  │  │                    │  │   conns    │  │  lists  │  │  volumes│ │
│  │  └────────────────────┘  └────────────┘  └─────────┘  └─────────┘ │
│  │                                                                    │  │
│  │  ┌──────────────────────────────────────────────────────────┐    │  │
│  │  │           Stream Processor (Async Processing)            │    │  │
│  │  │  • Processes telemetry stream                             │    │  │
│  │  │  • ML-based anomaly detection (future)                   │    │  │
│  │  │  • Predictive remediation (future)                       │    │  │
│  │  └──────────────────────────────────────────────────────────┘    │  │
│  │                                                                    │  │
│  └────────────────────┬───────────────────────────────────────────────┘│
│                       │                                                 │
│                       │ Remediation Actions                            │
│                       ▼                                                 │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │             Common Utilities & Policy Engine                      │  │
│  │  • OCI SDK client wrappers                                        │  │
│  │  • Remediation policy engine                                      │  │
│  │  • Logging and audit trail                                        │  │
│  │  • Tag-based policy evaluation                                    │  │
│  └──────────────────────────────────────────────────────────────────┘  │
│                                                                          │
└────────────────────────┬────────────────────────────────────────────────┘
                         │
                         │ Execute Remediation
                         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Infrastructure Layer (Modified)                       │
│  • Instances restarted/scaled                                           │
│  • Databases auto-scaled                                                │
│  • Load balancers backends drained                                      │
│  • Idle resources shutdown                                              │
└─────────────────────────────────────────────────────────────────────────┘
```

## Data Flow

### 1. Metrics Collection

```
Compute Instance → OCI Monitoring Agent → OCI Monitoring
                                              ↓
                                    Metric Evaluation
                                              ↓
                                         OCI Alarms
```

### 2. Log Collection

```
VCN Flow Logs ──┐
Function Logs ──┼→ Service Connector Hub → Log Analytics
Audit Logs ────┘                         → OCI Streaming
```

### 3. Alarm Triggered

```
Threshold Exceeded → Alarm Fires → Notification Topic → Function Invoked
                                                      → Email Sent
                                                      → Stream Updated
```

### 4. Remediation Execution

```
Function Invoked → Parse Alarm → Check Policy → Execute Action
                                                     ↓
                                              Log to Stream
                                                     ↓
                                           Update Infrastructure
```

## Component Details

### OCI Functions

| Function | Purpose | Trigger | Output |
|----------|---------|---------|--------|
| Remediation Orchestrator | Routes alarms to handlers | ONS Topic | Calls other functions |
| Compute Remediation | Handles compute issues | Orchestrator | OCI API calls |
| Database Remediation | Handles DB issues | Orchestrator | OCI API calls |
| Network Remediation | Handles network issues | Orchestrator | OCI API calls |
| Cost Optimization | Optimizes costs | Scheduled/Manual | OCI API calls |
| Stream Processor | Processes telemetry | OCI Streaming | Analysis results |

### OCI Streaming

| Stream | Purpose | Partitions | Retention |
|--------|---------|------------|-----------|
| Telemetry Stream | Real-time metrics/logs | 3 | 24h |
| Alarm Stream | Alarm notifications | 3 | 24h |
| Remediation Stream | Audit trail | 1 | 72h |

### Service Connector Hub

| Connector | Source | Target | Purpose |
|-----------|--------|--------|---------|
| Audit to Stream | Audit Logs | Telemetry Stream | Security analysis |
| Flow to Analytics | VCN Flow Logs | Log Analytics | Network analysis |
| Function to Analytics | Function Logs | Log Analytics | Debugging |
| Metrics to Stream | Monitoring | Telemetry Stream | Real-time processing |
| Remediation Archive | Remediation Stream | Object Storage | Long-term storage |

## Security Architecture

### IAM Configuration

```
Dynamic Group: aiops-functions-dg
├─ Matching Rule: resource.type = 'fnfunc'
└─ Policies:
   ├─ manage all-resources in compartment
   ├─ use virtual-network-family
   ├─ read metrics
   ├─ use ons-topics
   └─ use streams
```

### Network Isolation

```
VCN (10.0.0.0/16)
└─ Private Subnet (10.0.1.0/24)
   ├─ Functions (deployed here)
   ├─ Security List (restrictive egress/ingress)
   └─ Internet Gateway (for OCI API access)
```

### Data Encryption

- **At Rest**: All OCI services use encryption by default
- **In Transit**: TLS 1.2+ for all API communications
- **Secrets**: Stored in OCI Vault (when configured)

## Scalability Design

### Horizontal Scaling

- **Streaming**: Add partitions for higher throughput
- **Functions**: Auto-scale based on invocation load
- **Log Analytics**: Auto-scales with data volume

### Vertical Scaling

- **Function Memory**: Increase for more CPU
- **Stream Retention**: Increase for longer history
- **Log Retention**: Adjust based on compliance needs

### Performance Targets

| Metric | Target | Current |
|--------|--------|---------|
| Alarm to Remediation | < 30s | ~15s |
| Function Execution | < 60s | ~10s |
| Stream Lag | < 5min | ~1min |
| Remediation Success Rate | > 95% | ~98% |

## Disaster Recovery

### Backup Strategy

- **Terraform State**: Backed up to OCI Object Storage
- **Configuration**: Version controlled in Git
- **Remediation History**: 90-day retention in Object Storage
- **Logs**: 30-day retention in Log Analytics

### Recovery Procedures

1. **Function Failure**: Auto-retry with exponential backoff
2. **Stream Unavailable**: Queue in notifications, replay when available
3. **Complete Outage**: Deploy to secondary region using Terraform

## Future Enhancements

### Planned Features

1. **ML-Based Anomaly Detection**
   - Predictive failure detection
   - Anomaly-based alerting
   - Auto-tuning of thresholds

2. **Multi-Region Support**
   - Cross-region failover
   - Geo-distributed deployment
   - Region affinity routing

3. **Advanced Remediation**
   - Canary deployments
   - Blue-green switchover
   - Automated rollback

4. **Enhanced Integrations**
   - ServiceNow ticketing
   - Slack/Teams notifications
   - PagerDuty escalation

5. **Cost Analytics**
   - Detailed cost breakdown
   - Savings recommendations
   - Budget alerts

## References

- [OCI Functions Documentation](https://docs.oracle.com/en-us/iaas/Content/Functions/Concepts/functionsoverview.htm)
- [OCI Streaming Documentation](https://docs.oracle.com/en-us/iaas/Content/Streaming/Concepts/streamingoverview.htm)
- [OCI Monitoring Documentation](https://docs.oracle.com/en-us/iaas/Content/Monitoring/Concepts/monitoringoverview.htm)
- [Service Connector Hub Documentation](https://docs.oracle.com/en-us/iaas/Content/service-connector-hub/overview.htm)
