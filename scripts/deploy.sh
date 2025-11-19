#!/bin/bash

###############################################################################
# OCI AIOps - Deployment Script
# This script deploys the AIOps solution to OCI
###############################################################################

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."

    # Check if OCI CLI is installed
    if ! command -v oci &> /dev/null; then
        log_error "OCI CLI is not installed. Please install it first."
        exit 1
    fi

    # Check if Terraform is installed
    if ! command -v terraform &> /dev/null; then
        log_error "Terraform is not installed. Please install it first."
        exit 1
    fi

    # Check if Docker is installed
    if ! command -v docker &> /dev/null; then
        log_warning "Docker is not installed. You won't be able to build function images locally."
    fi

    # Check if fn CLI is installed
    if ! command -v fn &> /dev/null; then
        log_warning "Fn CLI is not installed. You won't be able to deploy functions."
    fi

    log_success "Prerequisites check completed"
}

# Setup OCI configuration
setup_oci_config() {
    log_info "Setting up OCI configuration..."

    if [ ! -f ~/.oci/config ]; then
        log_warning "OCI config not found. Please run 'oci setup config' first."
        exit 1
    fi

    # Test OCI connection
    if oci iam region list &> /dev/null; then
        log_success "OCI CLI configured correctly"
    else
        log_error "OCI CLI connection failed"
        exit 1
    fi
}

# Deploy Terraform infrastructure
deploy_infrastructure() {
    log_info "Deploying infrastructure with Terraform..."

    cd terraform

    # Check if terraform.tfvars exists
    if [ ! -f terraform.tfvars ]; then
        log_error "terraform.tfvars not found. Please copy from terraform.tfvars.example and configure."
        exit 1
    fi

    # Initialize Terraform
    log_info "Initializing Terraform..."
    terraform init

    # Validate Terraform configuration
    log_info "Validating Terraform configuration..."
    terraform validate

    # Plan Terraform deployment
    log_info "Planning Terraform deployment..."
    terraform plan -out=tfplan

    # Ask for confirmation
    read -p "Do you want to apply this plan? (yes/no): " confirm
    if [ "$confirm" != "yes" ]; then
        log_warning "Deployment cancelled by user"
        exit 0
    fi

    # Apply Terraform
    log_info "Applying Terraform configuration..."
    terraform apply tfplan

    # Save outputs
    terraform output -json > ../outputs.json

    cd ..

    log_success "Infrastructure deployed successfully"
}

# Build and deploy functions
deploy_functions() {
    log_info "Deploying OCI Functions..."

    # Get configuration from Terraform outputs
    if [ -f outputs.json ]; then
        APP_OCID=$(jq -r '.functions_application_id.value' outputs.json)
        REGION=$(jq -r '.region.value' outputs.json 2>/dev/null || echo "us-ashburn-1")
    else
        log_error "outputs.json not found. Please deploy infrastructure first."
        exit 1
    fi

    # Get tenancy namespace
    TENANCY_NAMESPACE=$(oci os ns get --query data --raw-output)

    log_info "Tenancy namespace: $TENANCY_NAMESPACE"
    log_info "Region: $REGION"

    # Login to OCIR (Oracle Cloud Infrastructure Registry)
    log_info "Logging in to OCIR..."
    docker login -u "${TENANCY_NAMESPACE}/$(oci iam user get --user-id $(oci iam user list --query 'data[0].id' --raw-output) --query 'data."name"' --raw-output)" ${REGION}.ocir.io

    # Deploy each function
    FUNCTIONS=("compute-remediation" "database-remediation" "network-remediation" "cost-optimization")

    for func in "${FUNCTIONS[@]}"; do
        log_info "Deploying function: $func"

        cd "functions/$func"

        # Copy common utilities
        cp -r ../common .

        # Build and deploy using fn CLI
        fn -v deploy --app "$APP_OCID"

        # Clean up
        rm -rf common

        cd ../..

        log_success "Function $func deployed"
    done

    log_success "All functions deployed successfully"
}

# Configure Log Analytics
configure_log_analytics() {
    log_info "Configuring Log Analytics..."

    # This would typically involve:
    # - Enabling Log Analytics namespace
    # - Creating log groups
    # - Importing saved searches
    # - Setting up dashboards

    log_warning "Log Analytics configuration should be completed manually via OCI Console"
    log_info "Please import queries from config/log-analytics/queries.json"
}

# Validate deployment
validate_deployment() {
    log_info "Validating deployment..."

    # Check if functions are active
    if [ -f outputs.json ]; then
        APP_OCID=$(jq -r '.functions_application_id.value' outputs.json)

        # List functions
        FUNC_COUNT=$(oci fn function list --application-id "$APP_OCID" --query 'length(data)' --raw-output)

        if [ "$FUNC_COUNT" -ge 4 ]; then
            log_success "All functions deployed: $FUNC_COUNT functions found"
        else
            log_warning "Expected 4+ functions, found $FUNC_COUNT"
        fi

        # Check if streams are active
        # Check if alarms are configured
        # etc.
    fi

    log_success "Deployment validation completed"
}

# Main deployment flow
main() {
    echo ""
    echo "========================================="
    echo "  OCI AIOps Deployment Script"
    echo "========================================="
    echo ""

    # Parse command line arguments
    SKIP_INFRA=false
    SKIP_FUNCTIONS=false

    while [[ $# -gt 0 ]]; do
        case $1 in
            --skip-infra)
                SKIP_INFRA=true
                shift
                ;;
            --skip-functions)
                SKIP_FUNCTIONS=true
                shift
                ;;
            --help)
                echo "Usage: $0 [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --skip-infra       Skip Terraform infrastructure deployment"
                echo "  --skip-functions   Skip OCI Functions deployment"
                echo "  --help             Show this help message"
                echo ""
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                exit 1
                ;;
        esac
    done

    # Run deployment steps
    check_prerequisites
    setup_oci_config

    if [ "$SKIP_INFRA" = false ]; then
        deploy_infrastructure
    else
        log_warning "Skipping infrastructure deployment"
    fi

    if [ "$SKIP_FUNCTIONS" = false ]; then
        deploy_functions
    else
        log_warning "Skipping functions deployment"
    fi

    configure_log_analytics
    validate_deployment

    echo ""
    log_success "AIOps deployment completed successfully!"
    echo ""
    echo "Next steps:"
    echo "  1. Review the deployed resources in OCI Console"
    echo "  2. Configure Log Analytics queries from config/log-analytics/"
    echo "  3. Set up dashboards in OCI Monitoring"
    echo "  4. Test remediation by triggering an alarm"
    echo ""
}

# Run main function
main "$@"
