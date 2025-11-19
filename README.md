# OCI AIOps - Automated Operations Platform

A comprehensive AIOps (Artificial Intelligence for IT Operations) solution for Oracle Cloud Infrastructure that provides automated issue detection and remediation based on telemetry data.

## Overview

This solution integrates multiple OCI services to create an intelligent, self-healing infrastructure:

- **OCI Functions**: Serverless remediation handlers
- **OCI Service Connector Hub**: Routes telemetry data between services
- **OCI Streaming**: Real-time event ingestion and processing
- **OCI Alarms**: Issue detection based on metrics
- **OCI Notifications**: Trigger remediation actions
- **OCI Log Analytics**: Log pattern detection and analysis
- **OCI Monitoring**: Metrics collection and visualization

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      OCI Infrastructure                          │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────┐      ┌──────────────┐      ┌──────────────┐  │
│  │  Compute     │      │  Database    │      │  Networking  │  │
│  │  Instances   │      │  Services    │      │  Resources   │  │
│  └──────┬───────┘      └──────┬───────┘      └──────┬───────┘  │
│         │                     │                     │            │
│         └─────────────────────┼─────────────────────┘            │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │     OCI Monitoring & Log Analytics      │             │
│         │  (Metrics, Logs, Events Collection)     │             │
│         └────────────────────┬────────────────────┘             │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │      Service Connector Hub              │             │
│         │  (Route data to Streaming & Analytics)  │             │
│         └────────────────────┬────────────────────┘             │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │         OCI Streaming                   │             │
│         │    (Real-time Event Processing)         │             │
│         └────────────────────┬────────────────────┘             │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │          OCI Alarms                     │             │
│         │   (Threshold & Anomaly Detection)       │             │
│         └────────────────────┬────────────────────┘             │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │      OCI Notifications                  │             │
│         │    (Alert Routing & Triggering)         │             │
│         └────────────────────┬────────────────────┘             │
│                              │                                   │
│         ┌────────────────────▼────────────────────┐             │
│         │       OCI Functions                     │             │
│         │   (Automated Remediation Handlers)      │             │
│         └─────────────────────────────────────────┘             │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
```

## Features

### Automated Remediation Scenarios

1. **Compute Instance Issues**
   - High CPU/Memory usage → Auto-scale or restart
   - Instance stopped → Auto-restart with health checks
   - Disk space issues → Clean temp files, expand volumes

2. **Database Issues**
   - Connection pool exhaustion → Reset connections
   - High query latency → Optimize queries, add indexes
   - Autonomous DB issues → Auto-scaling adjustments

3. **Network Issues**
   - Security list misconfigurations → Auto-correct rules
   - Load balancer backend failures → Remove unhealthy backends
   - VPN/FastConnect down → Failover to backup paths

4. **Application Issues**
   - Container crashes → Auto-restart with exponential backoff
   - Function timeout → Adjust memory/timeout settings
   - API Gateway errors → Circuit breaker activation

5. **Cost Optimization**
   - Idle resources → Auto-shutdown/downsize
   - Oversized instances → Rightsizing recommendations
   - Unused block volumes → Snapshot and delete

## Directory Structure

```
.
├── terraform/                  # Infrastructure as Code
│   ├── main.tf                # Main configuration
│   ├── variables.tf           # Variable definitions
│   ├── outputs.tf             # Output values
│   ├── functions.tf           # Functions configuration
│   ├── monitoring.tf          # Alarms and monitoring
│   ├── streaming.tf           # Streaming configuration
│   ├── notifications.tf       # Notification topics
│   └── service-connector.tf  # Service Connector Hub
├── functions/                 # OCI Functions code
│   ├── compute-remediation/   # Compute issue handlers
│   ├── database-remediation/  # Database issue handlers
│   ├── network-remediation/   # Network issue handlers
│   ├── cost-optimization/     # Cost optimization handlers
│   └── common/                # Shared utilities
├── config/                    # Configuration files
│   ├── alarms/                # Alarm definitions
│   ├── log-analytics/         # Log Analytics queries
│   ├── dashboards/            # Monitoring dashboards
│   └── policies/              # IAM policies
├── scripts/                   # Deployment and utility scripts
│   ├── deploy.sh              # Main deployment script
│   ├── setup-env.sh           # Environment setup
│   └── test-remediation.sh    # Testing utilities
└── docs/                      # Documentation
    ├── deployment-guide.md    # Deployment instructions
    ├── configuration-guide.md # Configuration details
    └── troubleshooting.md     # Common issues

```

## Prerequisites

- OCI Account with appropriate permissions
- OCI CLI installed and configured
- Terraform >= 1.0
- Python 3.9+ for function development
- Docker for local function testing

## Quick Start

1. **Clone and Configure**
   ```bash
   git clone <repository>
   cd AIOps
   cp terraform/terraform.tfvars.example terraform/terraform.tfvars
   # Edit terraform.tfvars with your OCI details
   ```

2. **Deploy Infrastructure**
   ```bash
   cd terraform
   terraform init
   terraform plan
   terraform apply
   ```

3. **Deploy Functions**
   ```bash
   ./scripts/deploy.sh
   ```

4. **Verify Deployment**
   ```bash
   ./scripts/test-remediation.sh
   ```

## Configuration

### Environment Variables

Create a `.env` file with the following:

```bash
OCI_TENANCY_OCID=ocid1.tenancy.oc1..xxx
OCI_USER_OCID=ocid1.user.oc1..xxx
OCI_REGION=us-ashburn-1
OCI_COMPARTMENT_OCID=ocid1.compartment.oc1..xxx
OCI_FINGERPRINT=xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx
OCI_PRIVATE_KEY_PATH=/path/to/private/key
```

### Alarm Thresholds

Edit `config/alarms/*.json` to customize alarm thresholds for your environment.

### Remediation Policies

Edit `config/policies/remediation-policy.json` to enable/disable specific remediation actions.

## Monitoring and Dashboards

Access the pre-configured dashboards:

1. **OCI Console → Monitoring → Dashboards**
2. Select "AIOps Dashboard"
3. View real-time metrics and remediation activities

## Security Considerations

- All functions run with least-privilege IAM policies
- Secrets stored in OCI Vault
- Audit logging enabled for all remediation actions
- Network isolation using private subnets
- Encryption at rest and in transit

## Cost Optimization

- Functions only charged when executing
- Streaming auto-scales based on load
- Log Analytics with retention policies
- Alarms with minimal evaluation frequency

## Troubleshooting

See [docs/troubleshooting.md](docs/troubleshooting.md) for common issues and solutions.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

Apache 2.0

## Support

For issues and questions, please open a GitHub issue or contact the infrastructure team.
