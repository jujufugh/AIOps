# OCI AIOps Deployment Guide

This guide provides detailed instructions for deploying the OCI AIOps solution.

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Initial Setup](#initial-setup)
3. [Infrastructure Deployment](#infrastructure-deployment)
4. [Function Deployment](#function-deployment)
5. [Configuration](#configuration)
6. [Verification](#verification)
7. [Post-Deployment](#post-deployment)

## Prerequisites

### Required Tools

- **OCI CLI**: Version 3.0 or later
- **Terraform**: Version 1.0 or later
- **Docker**: For building function images
- **Fn CLI**: For deploying OCI Functions
- **Python 3.9+**: For function development
- **Git**: For version control
- **jq**: For JSON processing

### Required OCI Permissions

Your OCI user must have the following permissions:

```
Allow group <your-group> to manage all-resources in compartment <target-compartment>
Allow group <your-group> to manage functions-family in tenancy
Allow group <your-group> to use virtual-network-family in tenancy
Allow group <your-group> to manage repos in tenancy
```

### OCI Resources Required

- Sufficient service limits for:
  - Compute instances
  - Functions
  - Streaming
  - Notifications
  - Log Analytics
  - Object Storage

## Initial Setup

### 1. Clone the Repository

```bash
git clone <repository-url>
cd AIOps
```

### 2. Run Environment Setup

```bash
./scripts/setup-env.sh
```

This script will:
- Install required tools (if not present)
- Configure OCI CLI
- Create initial configuration files

### 3. Configure OCI Authentication

If not already configured:

```bash
oci setup config
```

Provide:
- Tenancy OCID
- User OCID
- Region
- API key path

### 4. Create Terraform Variables

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars` with your values:

```hcl
tenancy_ocid       = "ocid1.tenancy.oc1..xxxxx"
user_ocid          = "ocid1.user.oc1..xxxxx"
fingerprint        = "xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx:xx"
private_key_path   = "~/.oci/oci_api_key.pem"
compartment_ocid   = "ocid1.compartment.oc1..xxxxx"
region             = "us-ashburn-1"

# Optional customizations
project_name = "aiops"
enable_auto_remediation = true
remediation_dry_run = false  # Set to true for testing
```

## Infrastructure Deployment

### 1. Initialize Terraform

```bash
cd terraform
terraform init
```

This downloads required providers and initializes the backend.

### 2. Review the Plan

```bash
terraform plan
```

Review the resources that will be created:
- 1 VCN with subnet
- 3 Streaming streams
- 6 OCI Functions
- 11 Alarms
- 3 Notification topics
- 5 Service Connector Hubs
- Log Analytics log group
- IAM policies and dynamic groups

### 3. Apply the Configuration

```bash
terraform apply
```

Type `yes` to confirm.

**Deployment time**: Approximately 10-15 minutes.

### 4. Save Outputs

```bash
terraform output -json > ../outputs.json
```

## Function Deployment

### 1. Login to Oracle Container Registry (OCIR)

```bash
TENANCY_NAMESPACE=$(oci os ns get --query data --raw-output)
REGION=us-ashburn-1

docker login -u "${TENANCY_NAMESPACE}/your-username" ${REGION}.ocir.io
```

Enter your auth token when prompted.

### 2. Deploy Functions

```bash
cd ..
./scripts/deploy.sh --skip-infra
```

This will:
- Build Docker images for each function
- Push images to OCIR
- Deploy functions to OCI

**Deployment time**: Approximately 5-10 minutes per function.

### 3. Verify Function Deployment

```bash
oci fn function list --application-id <app-ocid>
```

You should see 6 functions:
- remediation-orchestrator
- compute-remediation
- database-remediation
- network-remediation
- cost-optimization
- stream-processor

## Configuration

### 1. Configure Alarm Thresholds

Edit alarm configurations in `config/alarms/*.json` if needed, then update via OCI Console or CLI.

### 2. Configure Remediation Policies

Edit `config/policies/remediation-policy.json` to customize:
- Auto-remediation settings
- Approval requirements
- Tag-based policies
- Notification channels

### 3. Set Up Log Analytics

1. Navigate to OCI Console → Observability → Log Analytics
2. Enable Log Analytics if not already enabled
3. Import saved searches from `config/log-analytics/queries.json`
4. Create dashboards using imported queries

### 4. Configure Notifications (Optional)

To enable email notifications:

```bash
# Subscribe to critical topic
TOPIC_OCID=$(jq -r '.critical_topic_id.value' outputs.json)
oci ons subscription create \
  --topic-id $TOPIC_OCID \
  --protocol EMAIL \
  --subscription-endpoint your-email@example.com \
  --compartment-id <compartment-ocid>
```

Check your email and confirm the subscription.

## Verification

### 1. Test Functions

Run the test script:

```bash
./scripts/test-remediation.sh
```

This simulates alarms and verifies function responses.

### 2. Trigger a Test Alarm

Create a test instance and generate high CPU:

```bash
# Create test instance
oci compute instance launch \
  --availability-domain <ad> \
  --compartment-id <compartment-ocid> \
  --shape VM.Standard2.1 \
  --subnet-id <subnet-ocid> \
  --image-id <image-ocid> \
  --display-name aiops-test-instance

# SSH to instance and generate CPU load
stress --cpu 4 --timeout 300
```

Monitor:
- Alarms in OCI Console
- Function invocations
- Remediation logs in Log Analytics

### 3. Verify Service Connectors

Check Service Connector Hub status:

```bash
oci sch service-connector list \
  --compartment-id <compartment-ocid> \
  --lifecycle-state ACTIVE
```

All 5 connectors should be ACTIVE.

### 4. Check Streaming

Verify streams are receiving data:

```bash
STREAM_OCID=$(jq -r '.telemetry_stream_id.value' outputs.json)
oci streaming stream message get \
  --stream-id $STREAM_OCID \
  --cursor <cursor>
```

## Post-Deployment

### 1. Tag Resources for Auto-Remediation

Tag resources you want auto-remediated:

```bash
oci compute instance update \
  --instance-id <instance-ocid> \
  --freeform-tags '{"aiops_auto_restart":"true","aiops_auto_scale":"true"}'
```

Available tags:
- `aiops_auto_restart`: Enable auto-restart on failure
- `aiops_auto_scale`: Enable auto-scaling
- `aiops_cost_protection`: Protect from cost optimization

### 2. Set Up Monitoring Dashboard

1. Navigate to OCI Console → Monitoring → Dashboards
2. Create new dashboard named "AIOps Dashboard"
3. Add widgets for:
   - Active alarms
   - Function invocations
   - Remediation actions
   - Cost savings

### 3. Configure Backup and DR

- Set up regular backups of Terraform state
- Document recovery procedures
- Test failover scenarios

### 4. Enable Audit Logging

Ensure all remediation actions are logged:

```bash
# Verify audit logs are being collected
oci audit event list \
  --compartment-id <compartment-ocid> \
  --start-time <timestamp> \
  --end-time <timestamp>
```

## Troubleshooting

### Functions Not Deploying

**Issue**: Docker login fails to OCIR

**Solution**:
```bash
# Generate auth token in OCI Console
# Use format: ${TENANCY_NAMESPACE}/${USERNAME}
docker login ${REGION}.ocir.io
```

### Alarms Not Triggering

**Issue**: Alarms created but not triggering

**Solution**:
- Verify metric namespaces are correct
- Check alarm queries in OCI Console
- Ensure resources have monitoring agents installed

### Remediation Not Working

**Issue**: Functions invoked but no remediation occurs

**Solution**:
- Check DRY_RUN_MODE is set to false
- Verify IAM policies for dynamic group
- Review function logs in Log Analytics

### Terraform Errors

**Issue**: Terraform apply fails

**Solution**:
```bash
# Check for service limit issues
oci limits resource-availability get \
  --service-name compute \
  --limit-name standard-a1-cores \
  --compartment-id <compartment-ocid> \
  --availability-domain <ad>

# Retry with specific module
terraform apply -target=module.specific_module
```

## Next Steps

1. [Configuration Guide](configuration-guide.md) - Detailed configuration options
2. [Troubleshooting Guide](troubleshooting.md) - Common issues and solutions
3. Review and customize alarm thresholds
4. Set up custom dashboards
5. Implement custom remediation logic

## Support

For issues:
- Check [Troubleshooting Guide](troubleshooting.md)
- Review OCI documentation
- Open GitHub issue
- Contact support team

## Security Notes

- All function invocations are logged
- Remediation actions are audited
- Sensitive data stored in OCI Vault (when configured)
- Follow principle of least privilege for IAM policies
