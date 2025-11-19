# OCI AIOps - Notifications Configuration

# Notification Topic for Critical Alarms
resource "oci_ons_notification_topic" "aiops_critical_topic" {
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-critical-topic"
  description    = "Critical notifications for AIOps"
  freeform_tags  = var.freeform_tags
}

# Notification Topic for Warning Alarms
resource "oci_ons_notification_topic" "aiops_warning_topic" {
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-warning-topic"
  description    = "Warning notifications for AIOps"
  freeform_tags  = var.freeform_tags
}

# Notification Topic for Info/Remediation Alarms
resource "oci_ons_notification_topic" "aiops_info_topic" {
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-info-topic"
  description    = "Info notifications for AIOps remediation actions"
  freeform_tags  = var.freeform_tags
}

# Email subscription for critical notifications (optional)
resource "oci_ons_subscription" "aiops_email_subscription" {
  count          = var.enable_email_notifications ? 1 : 0
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.aiops_critical_topic.id
  protocol       = "EMAIL"
  endpoint       = var.notification_email
  freeform_tags  = var.freeform_tags
}

# Function subscription for critical alarms
resource "oci_ons_subscription" "aiops_critical_function_subscription" {
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.aiops_critical_topic.id
  protocol       = "ORACLE_FUNCTIONS"
  endpoint       = oci_functions_function.remediation_orchestrator.id
  freeform_tags  = var.freeform_tags
}

# Function subscription for warning alarms
resource "oci_ons_subscription" "aiops_warning_function_subscription" {
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.aiops_warning_topic.id
  protocol       = "ORACLE_FUNCTIONS"
  endpoint       = oci_functions_function.remediation_orchestrator.id
  freeform_tags  = var.freeform_tags
}

# Stream subscription for audit trail
resource "oci_ons_subscription" "aiops_stream_subscription" {
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.aiops_critical_topic.id
  protocol       = "STREAMING_SERVICE"
  endpoint       = oci_streaming_stream.aiops_alarm_stream.id
  freeform_tags  = var.freeform_tags
}
