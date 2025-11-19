# OCI AIOps Troubleshooting Guide

Common issues and solutions for the AIOps platform.

## Table of Contents

1. [Deployment Issues](#deployment-issues)
2. [Function Issues](#function-issues)
3. [Alarm Issues](#alarm-issues)
4. [Remediation Issues](#remediation-issues)
5. [Streaming Issues](#streaming-issues)
6. [Log Analytics Issues](#log-analytics-issues)
7. [Performance Issues](#performance-issues)
8. [Debugging Tips](#debugging-tips)

## Deployment Issues

### Terraform Apply Fails

#### Issue: Service Limit Exceeded

**Error**:
```
Error: 400-LimitExceeded
Service limit exceeded for resource type: standard-cores
```

**Solution**:
```bash
# Check current limits
oci limits resource-availability get \
  --service-name compute \
  --limit-name standard-a1-cores \
  --compartment-id <compartment-ocid> \
  --availability-domain <ad>

# Request limit increase via OCI Console
# Or deploy in different region
```

#### Issue: Insufficient Permissions

**Error**:
```
Error: 403-NotAuthorized
Authorization failed or requested resource not found
```

**Solution**:

Add required policies:

```
Allow group YourGroup to manage all-resources in compartment YourCompartment
Allow group YourGroup to manage functions-family in tenancy
Allow group YourGroup to use virtual-network-family in tenancy
```

#### Issue: Region Not Subscribed

**Error**:
```
Error: Region us-phoenix-1 is not subscribed
```

**Solution**:
```bash
# Subscribe to region via OCI Console
# Navigate to: Governance → Tenancy → Regions
# Click "Manage Regions" and subscribe
```

### Function Deployment Fails

#### Issue: Docker Push to OCIR Fails

**Error**:
```
unauthorized: authentication required
```

**Solution**:
```bash
# Get correct namespace
NAMESPACE=$(oci os ns get --query data --raw-output)

# Create auth token in OCI Console
# User Settings → Auth Tokens → Generate Token

# Login with correct format
docker login -u "${NAMESPACE}/your-username" ${REGION}.ocir.io
# Enter auth token as password
```

#### Issue: Function Image Too Large

**Error**:
```
Error: Image size exceeds maximum allowed (5GB)
```

**Solution**:

Optimize Dockerfile:

```dockerfile
# Use smaller base image
FROM python:3.9-slim

# Multi-stage build
FROM python:3.9 as builder
RUN pip install --target=/packages oci

FROM python:3.9-slim
COPY --from=builder /packages /packages
ENV PYTHONPATH=/packages
```

## Function Issues

### Function Invocation Fails

#### Issue: Function Timeout

**Error**:
```
502 Bad Gateway
Function timeout after 300 seconds
```

**Solution**:

Increase timeout in `terraform/functions.tf`:

```hcl
resource "oci_functions_function" "compute_remediation" {
  # ... other config ...
  timeout_in_seconds = 600  # Increase from 300
}
```

#### Issue: Out of Memory

**Error**:
```
Container killed due to memory limit
```

**Solution**:

Increase memory allocation:

```hcl
resource "oci_functions_function" "database_remediation" {
  # ... other config ...
  memory_in_mbs = 1024  # Increase from 512
}
```

#### Issue: Import Error

**Error**:
```
ModuleNotFoundError: No module named 'oci'
```

**Solution**:

Check `requirements.txt` includes all dependencies:

```txt
oci>=2.100.0
fdk>=0.1.60
requests>=2.28.0
```

Rebuild and redeploy function.

### Function Not Triggered

#### Issue: Notification Subscription Inactive

**Check**:
```bash
oci ons subscription list \
  --compartment-id <compartment-ocid> \
  --topic-id <topic-ocid>
```

**Solution**:
```bash
# If state is PENDING, check email for confirmation
# If state is DELETED, recreate subscription
oci ons subscription create \
  --topic-id <topic-ocid> \
  --protocol ORACLE_FUNCTIONS \
  --endpoint <function-ocid> \
  --compartment-id <compartment-ocid>
```

## Alarm Issues

### Alarms Not Triggering

#### Issue: Metric Not Being Collected

**Check**:
```bash
# Query metrics directly
oci monitoring metric-data summarize-metrics-data \
  --namespace oci_computeagent \
  --query-text "CpuUtilization[1m].mean()" \
  --compartment-id <compartment-ocid>
```

**Solution**:

For compute instances, ensure monitoring agent is installed:

```bash
# SSH to instance
sudo systemctl status oracle-cloud-agent
sudo systemctl enable oracle-cloud-agent
sudo systemctl start oracle-cloud-agent
```

#### Issue: Incorrect Alarm Query

**Check alarm query**:
```bash
oci monitoring alarm get --alarm-id <alarm-ocid>
```

**Common issues**:
- Wrong namespace
- Incorrect dimension filters
- Syntax errors in query

**Fix**:
```bash
oci monitoring alarm update \
  --alarm-id <alarm-ocid> \
  --query "CpuUtilization[1m].mean() > 80"
```

#### Issue: Alarm in Suppression

**Check**:
```bash
oci monitoring alarm get --alarm-id <alarm-ocid> \
  | jq '.data.suppression'
```

**Solution**:

Remove suppression:

```bash
oci monitoring alarm update \
  --alarm-id <alarm-ocid> \
  --suppression null
```

## Remediation Issues

### Remediation Not Working

#### Issue: Dry-Run Mode Enabled

**Check**:
```bash
oci fn application get --application-id <app-ocid> \
  | jq '.data.config.DRY_RUN_MODE'
```

**Solution**:
```bash
oci fn application update \
  --application-id <app-ocid> \
  --config '{"DRY_RUN_MODE":"false"}'
```

#### Issue: Insufficient IAM Permissions

**Check function logs**:
```bash
oci logging-search search-logs \
  --search-query "search \"<compartment-ocid>\" | where type='invoke' and data.functionName='compute-remediation'" \
  --time-start <timestamp> \
  --time-end <timestamp>
```

**Solution**:

Verify dynamic group policy:

```
Allow dynamic-group aiops-functions-dg to manage all-resources in compartment id <compartment-ocid>
```

#### Issue: Resource Protected by Tag

**Check resource tags**:
```bash
oci compute instance get --instance-id <instance-ocid> \
  | jq '.data."freeform-tags"'
```

**Solution**:

If `aiops_cost_protection` is true, remediation will be skipped. Remove tag if remediation is desired:

```bash
oci compute instance update \
  --instance-id <instance-ocid> \
  --freeform-tags '{"aiops_cost_protection":"false"}'
```

### Remediation Loop

#### Issue: Resource Keeps Getting Remediated

**Symptoms**:
- Same resource remediated multiple times
- Alarm keeps triggering

**Check**:
```bash
# Review remediation history
oci logging-search search-logs \
  --search-query "search \"*\" | where action_type='instance_restart' and resource_id='<instance-ocid>'"
```

**Solution**:

1. Increase cooldown period in policy config
2. Investigate root cause (why resource keeps failing)
3. Temporarily add `aiops_cost_protection` tag

## Streaming Issues

### Stream Not Receiving Data

#### Issue: Service Connector Inactive

**Check**:
```bash
oci sch service-connector get \
  --service-connector-id <connector-ocid>
```

**Solution**:
```bash
# Activate connector
oci sch service-connector activate \
  --service-connector-id <connector-ocid>
```

#### Issue: Stream Throttling

**Symptoms**:
- Messages delayed
- High latency

**Check**:
```bash
oci streaming stream get --stream-id <stream-ocid>
```

**Solution**:

Increase partitions:

```hcl
# terraform/streaming.tf
resource "oci_streaming_stream" "aiops_telemetry_stream" {
  partitions = 5  # Increase from 3
}
```

## Log Analytics Issues

### Logs Not Appearing

#### Issue: Log Analytics Not Enabled

**Solution**:
```bash
# Enable Log Analytics
oci log-analytics namespace onboard \
  --namespace-name <namespace> \
  --compartment-id <tenancy-ocid>
```

#### Issue: Service Connector Misconfigured

**Check target**:
```bash
oci sch service-connector get \
  --service-connector-id <connector-ocid> \
  | jq '.data.target'
```

**Verify log group exists**:
```bash
oci log-analytics log-group list \
  --namespace-name <namespace> \
  --compartment-id <compartment-ocid>
```

### Queries Return No Results

#### Issue: Incorrect Time Range

**Solution**:

Adjust time range in query:

```sql
search "*"
| where timestamp >= now() - 24h  # Last 24 hours
| where 'Log Source' = 'OCI Function Logs'
```

#### Issue: Log Source Not Configured

**Solution**:

Configure log source in Service Connector:

```bash
oci sch service-connector update \
  --service-connector-id <connector-ocid> \
  --target '{
    "kind": "loggingAnalytics",
    "logGroupId": "<log-group-ocid>",
    "logSourceIdentifier": "OCI Function Logs"
  }'
```

## Performance Issues

### High Function Latency

**Symptoms**:
- Functions taking > 30 seconds
- Timeouts

**Diagnosis**:
```bash
# Check function metrics
oci monitoring metric-data summarize-metrics-data \
  --namespace oci_faas \
  --query-text "FunctionExecutionDuration[1m].mean()"
```

**Solutions**:

1. **Increase memory** (more CPU allocated):
   ```hcl
   memory_in_mbs = 1024  # Double memory = ~2x CPU
   ```

2. **Optimize code**:
   - Cache OCI client connections
   - Use async operations
   - Minimize API calls

3. **Use concurrent processing**:
   ```python
   from concurrent.futures import ThreadPoolExecutor

   with ThreadPoolExecutor(max_workers=5) as executor:
       results = executor.map(process_instance, instances)
   ```

### High Stream Lag

**Symptoms**:
- Messages delayed
- Backlog building up

**Check**:
```bash
oci streaming stream get --stream-id <stream-ocid> \
  | jq '.data."messages-endpoint"'

# Check partition lag
oci streaming stream message get \
  --stream-id <stream-ocid> \
  --cursor <cursor> \
  | jq '.data | length'
```

**Solutions**:

1. Increase partitions
2. Increase function concurrency
3. Optimize message processing

## Debugging Tips

### Enable Debug Logging

In function code:

```python
import logging

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

logger.debug("Detailed debug information")
```

### View Function Logs

```bash
# Real-time logs
oci logging-search search-logs \
  --search-query "search \"<compartment-ocid>\" | where type='invoke'" \
  --is-return-field-info false \
  | jq -r '.data.results[].data.message'

# Or use OCI Console
# Logging → Search → Select compartment
```

### Test Functions Locally

```bash
# Install fn CLI
curl -LSs https://raw.githubusercontent.com/fnproject/cli/master/install | sh

# Start local fn server
fn start

# Create app
fn create app aiops-local

# Deploy function locally
cd functions/compute-remediation
fn deploy --app aiops-local --local

# Invoke locally
echo '{"test":"data"}' | fn invoke aiops-local compute-remediation
```

### Trace API Calls

Add to function code:

```python
import oci

# Enable request/response logging
oci.base_client.is_http_log_enabled(True)
```

### Check Terraform State

```bash
# Show current state
terraform show

# Show specific resource
terraform state show oci_functions_function.compute_remediation

# Refresh state
terraform refresh
```

## Getting Help

### Log Collection

Collect these for support:

```bash
# Function logs
oci logging-search search-logs \
  --search-query "search \"*\" | where type='invoke'" \
  --time-start <timestamp> \
  > function-logs.json

# Terraform state
terraform show > terraform-state.txt

# Resource details
oci fn application get --application-id <app-ocid> \
  > app-details.json
```

### Useful Commands

```bash
# Check all alarms
oci monitoring alarm list --compartment-id <compartment-ocid>

# Check all functions
oci fn function list --application-id <app-ocid>

# Check all streams
oci streaming stream list --compartment-id <compartment-ocid>

# Check service connectors
oci sch service-connector list --compartment-id <compartment-ocid>
```

### Support Channels

1. GitHub Issues: For bugs and feature requests
2. OCI Support: For OCI service issues
3. Community Slack: For general questions
4. Documentation: Review docs for updates

## Prevention

### Regular Maintenance

```bash
# Weekly checks
./scripts/health-check.sh

# Monthly reviews
- Review alarm thresholds
- Check remediation success rates
- Update function dependencies
- Review and archive logs
```

### Monitoring

Set up alerts for:
- Function failure rate > 10%
- Stream lag > 1 hour
- Remediation success rate < 80%
- High function latency

## Next Steps

- [Deployment Guide](deployment-guide.md)
- [Configuration Guide](configuration-guide.md)
- Review OCI documentation
- Join community forums
