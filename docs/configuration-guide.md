# OCI AIOps Configuration Guide

This guide details all configuration options for the AIOps solution.

## Table of Contents

1. [Terraform Variables](#terraform-variables)
2. [Alarm Configuration](#alarm-configuration)
3. [Remediation Policies](#remediation-policies)
4. [Function Configuration](#function-configuration)
5. [Log Analytics](#log-analytics)
6. [Tag-Based Policies](#tag-based-policies)
7. [Advanced Configuration](#advanced-configuration)

## Terraform Variables

### Required Variables

These must be set in `terraform/terraform.tfvars`:

| Variable | Description | Example |
|----------|-------------|---------|
| `tenancy_ocid` | OCI Tenancy OCID | `ocid1.tenancy.oc1..xxx` |
| `user_ocid` | OCI User OCID | `ocid1.user.oc1..xxx` |
| `fingerprint` | API Key Fingerprint | `xx:xx:xx:...` |
| `private_key_path` | Path to API private key | `~/.oci/key.pem` |
| `compartment_ocid` | Target Compartment OCID | `ocid1.compartment.oc1..xxx` |
| `region` | OCI Region | `us-ashburn-1` |

### Optional Variables

#### Project Configuration

```hcl
# Project identification
project_name = "aiops"          # Prefix for all resources
environment  = "prod"            # Environment name

# Tags applied to all resources
freeform_tags = {
  "Project"     = "AIOps"
  "ManagedBy"   = "Terraform"
  "Environment" = "Production"
  "CostCenter"  = "IT-Ops"
}
```

#### Streaming Configuration

```hcl
# Stream partitions (more = higher throughput)
stream_partitions      = 3

# Retention period in hours
stream_retention_hours = 24
```

**Recommendations**:
- Development: 1-2 partitions, 24h retention
- Production: 3-5 partitions, 72h retention
- High-volume: 5-10 partitions, 48h retention

#### Function Configuration

```hcl
# Memory allocation per function (MB)
function_memory_mb       = 512

# Function timeout (seconds)
function_timeout_seconds = 300
```

**Sizing Guidelines**:

| Function | Recommended Memory | Timeout |
|----------|-------------------|---------|
| Compute Remediation | 512 MB | 300s |
| Database Remediation | 1024 MB | 300s |
| Network Remediation | 512 MB | 300s |
| Cost Optimization | 512 MB | 600s |
| Stream Processor | 1024 MB | 600s |

#### Alarm Thresholds

```hcl
# CPU threshold for alarms (%)
cpu_threshold_percentage    = 80

# Memory threshold (%)
memory_threshold_percentage = 85

# Disk threshold (%)
disk_threshold_percentage   = 90

# Alarm evaluation frequency (minutes)
alarm_evaluation_frequency  = 5
```

**Tuning Guide**:

| Workload Type | CPU | Memory | Disk |
|---------------|-----|--------|------|
| Web Servers | 70% | 80% | 85% |
| Databases | 80% | 90% | 90% |
| Batch Processing | 85% | 85% | 80% |
| Development | 90% | 90% | 85% |

#### Remediation Settings

```hcl
# Enable automatic remediation
enable_auto_remediation = true

# Run in dry-run mode (no actual changes)
remediation_dry_run = false

# Maximum remediation attempts
max_remediation_attempts = 3
```

#### Cost Optimization

```hcl
# Enable cost optimization features
enable_cost_optimization = true

# Hours of idle time before shutdown
idle_instance_threshold_hours = 24
```

#### Logging

```hcl
# Log retention in days
log_retention_days = 30
```

**Compliance Requirements**:
- Financial: 90+ days
- Healthcare: 180+ days
- General: 30-60 days

#### Notifications

```hcl
# Enable email notifications
enable_email_notifications = true

# Email for critical alerts
notification_email = "ops-team@example.com"
```

## Alarm Configuration

Alarms are defined in JSON files under `config/alarms/`.

### Compute Alarms

File: `config/alarms/compute-alarms.json`

```json
{
  "name": "High CPU Utilization",
  "namespace": "oci_computeagent",
  "metric_name": "CpuUtilization",
  "query": "CpuUtilization[1m].mean()",
  "threshold": 80,
  "severity": "CRITICAL",
  "evaluation_period": "5m",
  "remediation_strategy": "restart_or_scale"
}
```

**Configuration Options**:

- `severity`: CRITICAL, WARNING, INFO
- `evaluation_period`: How long metric must exceed threshold
- `remediation_strategy`: Action to take
  - `restart_or_scale`: Try restart, then scale
  - `scale_up`: Immediately scale up
  - `restart`: Only restart
  - `notify`: Notification only

### Database Alarms

File: `config/alarms/database-alarms.json`

Common database metrics:

| Metric | Threshold | Action |
|--------|-----------|--------|
| CpuUtilization | 80% | Enable autoscaling |
| SessionCount | 90 | Connection cleanup |
| StorageUtilization | 85% | Enable storage autoscaling |
| AverageResponseTime | 1000ms | Performance investigation |

### Network Alarms

File: `config/alarms/network-alarms.json`

Network-specific configurations:

```json
{
  "name": "Load Balancer Unhealthy Backends",
  "remediation_strategy": "drain_unhealthy_backends",
  "additional_config": {
    "drain_timeout_seconds": 300,
    "health_check_interval": 30
  }
}
```

## Remediation Policies

File: `config/policies/remediation-policy.json`

### Global Settings

```json
{
  "global_settings": {
    "enable_auto_remediation": true,
    "dry_run_mode": false,
    "max_remediation_attempts": 3,
    "remediation_cooldown_minutes": 15
  }
}
```

### Resource-Specific Policies

#### Compute Policies

```json
{
  "resource_policies": {
    "compute": {
      "high_cpu": {
        "enabled": true,
        "auto_restart": true,
        "auto_scale": true,
        "require_approval": false,
        "max_scale_factor": 2,
        "cooldown_minutes": 30
      }
    }
  }
}
```

**Options Explained**:

- `enabled`: Enable this remediation type
- `auto_restart`: Allow automatic restarts
- `auto_scale`: Allow automatic scaling
- `require_approval`: Require human approval (future feature)
- `max_scale_factor`: Maximum size increase (2x = double)
- `cooldown_minutes`: Wait period before re-attempting

#### Database Policies

```json
{
  "database": {
    "high_cpu": {
      "enabled": true,
      "enable_autoscaling": true,
      "require_approval": false
    },
    "high_connections": {
      "enabled": true,
      "kill_idle_connections": false,
      "require_approval": true
    }
  }
}
```

**Database-Specific Options**:

- `kill_idle_connections`: Terminate idle connections (dangerous!)
- `enable_autoscaling`: Enable ADB auto-scaling
- `enable_storage_autoscaling`: Enable storage auto-scaling

### Tag-Based Policies

Resources can be tagged to control remediation behavior:

```json
{
  "tag_based_policies": {
    "aiops_auto_restart": {
      "description": "Enable automatic restart",
      "value": "true",
      "applies_to": ["compute"]
    },
    "aiops_cost_protection": {
      "description": "Protect from cost optimization",
      "value": "true",
      "applies_to": ["compute", "database", "storage"]
    }
  }
}
```

**Apply tags to resources**:

```bash
oci compute instance update \
  --instance-id ocid1.instance.xxx \
  --freeform-tags '{
    "aiops_auto_restart": "true",
    "aiops_auto_scale": "true",
    "aiops_cost_protection": "false"
  }'
```

### Notification Rules

```json
{
  "notification_rules": {
    "critical_actions": {
      "channels": ["email", "slack", "pagerduty"],
      "actions": ["instance_restart", "database_start"]
    },
    "warning_actions": {
      "channels": ["slack"],
      "actions": ["drain_backends", "cleanup_connections"]
    }
  }
}
```

## Function Configuration

Functions receive configuration via environment variables set in Terraform.

### Environment Variables

Set in `terraform/functions.tf`:

```hcl
config = {
  "COMPARTMENT_OCID"         = var.compartment_ocid
  "REGION"                   = var.region
  "ENABLE_AUTO_REMEDIATION"  = var.enable_auto_remediation
  "DRY_RUN_MODE"            = var.remediation_dry_run
  "MAX_REMEDIATION_ATTEMPTS" = var.max_remediation_attempts
}
```

### Custom Function Configuration

Add custom environment variables:

```hcl
config = {
  # ... existing config ...

  # Custom settings
  "SLACK_WEBHOOK_URL"        = var.slack_webhook
  "PAGERDUTY_API_KEY"        = var.pagerduty_key
  "CUSTOM_ALERT_THRESHOLD"   = "95"
}
```

Access in function code:

```python
import os

slack_webhook = os.getenv('SLACK_WEBHOOK_URL')
threshold = int(os.getenv('CUSTOM_ALERT_THRESHOLD', '80'))
```

## Log Analytics

### Saved Searches

Import from `config/log-analytics/queries.json`:

1. Navigate to Log Analytics → Administration → Saved Searches
2. Click "Import"
3. Upload `queries.json`

### Custom Queries

Create custom queries for your environment:

```sql
-- Find frequently failing remediation
search "*"
| where 'Log Source' = 'OCI Function Logs'
  and success = 'false'
| stats count by resource_id, action_type
| where count > 5
| sort by count desc
```

### Dashboards

Create dashboards with:
- Remediation success rate
- Top failing resources
- Cost savings trends
- Alarm frequency heatmap

## Tag-Based Policies

### Standard Tags

| Tag | Purpose | Values | Default |
|-----|---------|--------|---------|
| `aiops_auto_restart` | Enable auto-restart | true/false | false |
| `aiops_auto_scale` | Enable auto-scaling | true/false | false |
| `aiops_cost_protection` | Protect from cost actions | true/false | false |
| `aiops_maintenance_window` | Preferred maintenance time | HH:MM-HH:MM | any |

### Applying Tags

**Via OCI CLI**:

```bash
oci compute instance update \
  --instance-id <ocid> \
  --freeform-tags file://tags.json
```

**tags.json**:
```json
{
  "aiops_auto_restart": "true",
  "aiops_auto_scale": "true",
  "aiops_maintenance_window": "02:00-04:00"
}
```

**Via Terraform**:

```hcl
resource "oci_core_instance" "example" {
  # ... other config ...

  freeform_tags = {
    "aiops_auto_restart" = "true"
    "aiops_auto_scale"   = "true"
  }
}
```

## Advanced Configuration

### Multi-Region Deployment

Deploy to multiple regions:

```hcl
# terraform/terraform.tfvars
regions = ["us-ashburn-1", "us-phoenix-1"]
```

### Custom Remediation Logic

Add custom remediation handlers:

1. Create new function in `functions/custom-remediation/`
2. Add to `terraform/functions.tf`
3. Configure alarm to trigger custom function

### Integration with External Systems

#### Slack Integration

```python
# In function code
import requests

def send_slack_notification(message):
    webhook_url = os.getenv('SLACK_WEBHOOK_URL')
    payload = {'text': message}
    requests.post(webhook_url, json=payload)
```

#### PagerDuty Integration

```python
import pdpyras

def create_pagerduty_incident(summary, severity):
    api_key = os.getenv('PAGERDUTY_API_KEY')
    session = pdpyras.APISession(api_key)
    # Create incident...
```

### Performance Tuning

#### Stream Processing

For high-volume environments:

```hcl
stream_partitions = 10
function_memory_mb = 1024
```

#### Cost Optimization

For cost-sensitive environments:

```hcl
stream_retention_hours = 12
log_retention_days = 7
function_memory_mb = 256
```

## Best Practices

1. **Start with dry-run mode enabled**
2. **Test in non-production first**
3. **Monitor remediation success rates**
4. **Regularly review and adjust thresholds**
5. **Keep audit logs for compliance**
6. **Use tags for fine-grained control**
7. **Set up alerts for failed remediation**
8. **Document custom configurations**

## Next Steps

- [Deployment Guide](deployment-guide.md)
- [Troubleshooting Guide](troubleshooting.md)
- Review alarm configurations
- Customize remediation policies
- Set up monitoring dashboards
