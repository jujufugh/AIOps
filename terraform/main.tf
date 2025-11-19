# OCI AIOps - Main Terraform Configuration

terraform {
  required_version = ">= 1.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "~> 5.0"
    }
  }
}

provider "oci" {
  tenancy_ocid     = var.tenancy_ocid
  user_ocid        = var.user_ocid
  fingerprint      = var.fingerprint
  private_key_path = var.private_key_path
  region           = var.region
}

# Data sources
data "oci_identity_availability_domains" "ads" {
  compartment_id = var.tenancy_ocid
}

data "oci_identity_regions" "home_region" {
  filter {
    name   = "key"
    values = [data.oci_identity_tenancy.tenancy.home_region_key]
  }
}

data "oci_identity_tenancy" "tenancy" {
  tenancy_id = var.tenancy_ocid
}

# VCN for Functions and other resources
resource "oci_core_vcn" "aiops_vcn" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-vcn"
  cidr_block     = var.vcn_cidr
  dns_label      = "aiops"
  freeform_tags  = var.freeform_tags
}

resource "oci_core_subnet" "aiops_subnet" {
  compartment_id      = var.compartment_ocid
  vcn_id              = oci_core_vcn.aiops_vcn.id
  display_name        = "${var.project_name}-subnet"
  cidr_block          = var.subnet_cidr
  dns_label           = "aiopssubnet"
  route_table_id      = oci_core_route_table.aiops_rt.id
  security_list_ids   = [oci_core_security_list.aiops_sl.id]
  dhcp_options_id     = oci_core_vcn.aiops_vcn.default_dhcp_options_id
  freeform_tags       = var.freeform_tags
}

resource "oci_core_internet_gateway" "aiops_igw" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aiops_vcn.id
  display_name   = "${var.project_name}-igw"
  enabled        = true
  freeform_tags  = var.freeform_tags
}

resource "oci_core_route_table" "aiops_rt" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aiops_vcn.id
  display_name   = "${var.project_name}-rt"
  freeform_tags  = var.freeform_tags

  route_rules {
    network_entity_id = oci_core_internet_gateway.aiops_igw.id
    destination       = "0.0.0.0/0"
    destination_type  = "CIDR_BLOCK"
  }
}

resource "oci_core_security_list" "aiops_sl" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aiops_vcn.id
  display_name   = "${var.project_name}-sl"
  freeform_tags  = var.freeform_tags

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
    stateless   = false
  }

  ingress_security_rules {
    protocol    = "6" # TCP
    source      = var.vcn_cidr
    stateless   = false
    description = "Allow internal VCN traffic"

    tcp_options {
      min = 1
      max = 65535
    }
  }
}

# Log Group for centralized logging
resource "oci_logging_log_group" "aiops_log_group" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-log-group"
  description    = "Log group for AIOps components"
  freeform_tags  = var.freeform_tags
}

# Dynamic Group for Functions
resource "oci_identity_dynamic_group" "aiops_functions_dg" {
  provider       = oci.home_region
  compartment_id = var.tenancy_ocid
  name           = "${var.project_name}-functions-dg"
  description    = "Dynamic group for AIOps functions"
  matching_rule  = "ALL {resource.type = 'fnfunc', resource.compartment.id = '${var.compartment_ocid}'}"
  freeform_tags  = var.freeform_tags
}

# IAM Policy for Functions
resource "oci_identity_policy" "aiops_functions_policy" {
  provider       = oci.home_region
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-functions-policy"
  description    = "Policy for AIOps functions to manage resources"
  freeform_tags  = var.freeform_tags

  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to manage all-resources in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to use virtual-network-family in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to read metrics in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to read alarms in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to use ons-topics in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to use stream-push in compartment id ${var.compartment_ocid}",
    "Allow dynamic-group ${oci_identity_dynamic_group.aiops_functions_dg.name} to use stream-pull in compartment id ${var.compartment_ocid}",
  ]
}

# Home region provider for IAM resources
provider "oci" {
  alias            = "home_region"
  tenancy_ocid     = var.tenancy_ocid
  user_ocid        = var.user_ocid
  fingerprint      = var.fingerprint
  private_key_path = var.private_key_path
  region           = data.oci_identity_regions.home_region.regions[0].name
}
