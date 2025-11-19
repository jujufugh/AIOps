#!/bin/bash

###############################################################################
# OCI AIOps - Environment Setup Script
# Sets up development environment for AIOps
###############################################################################

set -e

GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

echo ""
echo "========================================="
echo "  OCI AIOps Environment Setup"
echo "========================================="
echo ""

# Install OCI CLI
install_oci_cli() {
    if ! command -v oci &> /dev/null; then
        log_info "Installing OCI CLI..."
        bash -c "$(curl -L https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.sh)" -- --accept-all-defaults
        log_success "OCI CLI installed"
    else
        log_info "OCI CLI already installed"
    fi
}

# Install Terraform
install_terraform() {
    if ! command -v terraform &> /dev/null; then
        log_info "Installing Terraform..."
        if [[ "$OSTYPE" == "linux-gnu"* ]]; then
            wget -O- https://apt.releases.hashicorp.com/gpg | gpg --dearmor | sudo tee /usr/share/keyrings/hashicorp-archive-keyring.gpg
            echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
            sudo apt update && sudo apt install terraform
        elif [[ "$OSTYPE" == "darwin"* ]]; then
            brew tap hashicorp/tap
            brew install hashicorp/tap/terraform
        fi
        log_success "Terraform installed"
    else
        log_info "Terraform already installed"
    fi
}

# Install Fn CLI
install_fn_cli() {
    if ! command -v fn &> /dev/null; then
        log_info "Installing Fn CLI..."
        curl -LSs https://raw.githubusercontent.com/fnproject/cli/master/install | sh
        log_success "Fn CLI installed"
    else
        log_info "Fn CLI already installed"
    fi
}

# Install Python dependencies
install_python_deps() {
    log_info "Installing Python dependencies..."
    pip3 install --upgrade oci-cli
    pip3 install oci fdk
    log_success "Python dependencies installed"
}

# Configure OCI CLI
configure_oci() {
    if [ ! -f ~/.oci/config ]; then
        log_info "Configuring OCI CLI..."
        oci setup config
    else
        log_info "OCI CLI already configured"
    fi
}

# Create terraform.tfvars from example
setup_terraform_vars() {
    if [ ! -f terraform/terraform.tfvars ]; then
        log_info "Creating terraform.tfvars..."
        cp terraform/terraform.tfvars.example terraform/terraform.tfvars
        log_info "Please edit terraform/terraform.tfvars with your OCI details"
    else
        log_info "terraform.tfvars already exists"
    fi
}

# Main
main() {
    install_oci_cli
    install_terraform
    install_fn_cli
    install_python_deps
    configure_oci
    setup_terraform_vars

    echo ""
    log_success "Environment setup completed!"
    echo ""
    echo "Next steps:"
    echo "  1. Edit terraform/terraform.tfvars with your OCI configuration"
    echo "  2. Run ./scripts/deploy.sh to deploy the AIOps solution"
    echo ""
}

main "$@"
