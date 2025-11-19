#!/bin/bash

###############################################################################
# OCI AIOps - Test Remediation Script
# This script tests the remediation functions
###############################################################################

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Test compute remediation
test_compute_remediation() {
    log_info "Testing compute remediation function..."

    FUNC_OCID=$(jq -r '.compute_remediation_function_id.value' ../outputs.json)

    # Simulate high CPU alarm
    TEST_PAYLOAD='{
        "body": {
            "alarmId": "ocid1.alarm.test",
            "title": "High CPU Test",
            "severity": "CRITICAL",
            "metricNamespace": "oci_computeagent",
            "metricName": "CpuUtilization",
            "resourceId": "ocid1.instance.test",
            "currentValue": 85,
            "threshold": 80
        }
    }'

    log_info "Invoking function with test payload..."
    echo "$TEST_PAYLOAD" | oci fn function invoke --function-id "$FUNC_OCID" --file - --body -

    log_success "Compute remediation test completed"
}

# Test database remediation
test_database_remediation() {
    log_info "Testing database remediation function..."

    FUNC_OCID=$(jq -r '.database_remediation_function_id.value' ../outputs.json)

    TEST_PAYLOAD='{
        "body": {
            "alarmId": "ocid1.alarm.test",
            "title": "High DB CPU Test",
            "severity": "CRITICAL",
            "metricNamespace": "oci_autonomous_database",
            "metricName": "CpuUtilization",
            "resourceId": "ocid1.autonomousdatabase.test",
            "currentValue": 85,
            "threshold": 80
        }
    }'

    log_info "Invoking function with test payload..."
    echo "$TEST_PAYLOAD" | oci fn function invoke --function-id "$FUNC_OCID" --file - --body -

    log_success "Database remediation test completed"
}

# Test cost optimization
test_cost_optimization() {
    log_info "Testing cost optimization function..."

    FUNC_OCID=$(jq -r '.cost_optimization_function_id.value' ../outputs.json)

    TEST_PAYLOAD='{"action": "report"}'

    log_info "Generating cost optimization report..."
    echo "$TEST_PAYLOAD" | oci fn function invoke --function-id "$FUNC_OCID" --file - --body -

    log_success "Cost optimization test completed"
}

# Main
main() {
    echo ""
    echo "========================================="
    echo "  OCI AIOps Remediation Testing"
    echo "========================================="
    echo ""

    if [ ! -f ../outputs.json ]; then
        log_warning "outputs.json not found. Please deploy infrastructure first."
        exit 1
    fi

    log_warning "These tests will invoke functions with simulated alarms"
    log_warning "Make sure DRY_RUN_MODE is enabled to avoid actual changes"
    echo ""
    read -p "Continue with tests? (yes/no): " confirm

    if [ "$confirm" != "yes" ]; then
        log_info "Tests cancelled"
        exit 0
    fi

    test_compute_remediation
    echo ""
    test_database_remediation
    echo ""
    test_cost_optimization
    echo ""

    log_success "All tests completed!"
}

main "$@"
