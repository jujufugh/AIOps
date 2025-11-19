"""
OCI AIOps - Common OCI Utilities
Shared utilities for OCI SDK operations across all remediation functions
"""

import oci
import os
import json
import logging
from typing import Dict, Any, Optional

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class OCIClient:
    """Wrapper class for OCI SDK clients with automatic authentication"""

    def __init__(self):
        """Initialize OCI clients using instance principal authentication"""
        try:
            # Use instance principal for authentication (for Functions)
            signer = oci.auth.signers.get_resource_principals_signer()
            self.signer = signer

            # Get configuration from environment
            self.compartment_id = os.getenv('COMPARTMENT_OCID')
            self.region = os.getenv('REGION', 'us-ashburn-1')

            # Initialize common clients
            self.compute_client = oci.core.ComputeClient(config={}, signer=signer)
            self.network_client = oci.core.VirtualNetworkClient(config={}, signer=signer)
            self.database_client = oci.database.DatabaseClient(config={}, signer=signer)
            self.monitoring_client = oci.monitoring.MonitoringClient(config={}, signer=signer)
            self.notifications_client = oci.ons.NotificationDataPlaneClient(config={}, signer=signer)
            self.streaming_client = oci.streaming.StreamClient(config={}, signer=signer)
            self.lb_client = oci.load_balancer.LoadBalancerClient(config={}, signer=signer)
            self.identity_client = oci.identity.IdentityClient(config={}, signer=signer)
            self.object_storage_client = oci.object_storage.ObjectStorageClient(config={}, signer=signer)
            self.autonomous_db_client = oci.database.DatabaseClient(config={}, signer=signer)

            logger.info(f"OCI clients initialized for region: {self.region}")

        except Exception as e:
            logger.error(f"Failed to initialize OCI clients: {str(e)}")
            raise

    def get_instance_details(self, instance_id: str) -> Optional[oci.core.models.Instance]:
        """Get compute instance details"""
        try:
            response = self.compute_client.get_instance(instance_id)
            return response.data
        except Exception as e:
            logger.error(f"Error getting instance {instance_id}: {str(e)}")
            return None

    def get_database_details(self, database_id: str) -> Optional[oci.database.models.Database]:
        """Get database details"""
        try:
            response = self.database_client.get_database(database_id)
            return response.data
        except Exception as e:
            logger.error(f"Error getting database {database_id}: {str(e)}")
            return None

    def publish_to_stream(self, stream_id: str, messages: list) -> bool:
        """Publish messages to OCI Stream"""
        try:
            stream_endpoint = os.getenv('STREAM_ENDPOINT')
            if stream_endpoint:
                stream_client = oci.streaming.StreamClient(
                    config={},
                    signer=self.signer,
                    service_endpoint=stream_endpoint
                )
            else:
                stream_client = self.streaming_client

            put_messages_details = oci.streaming.models.PutMessagesDetails(messages=messages)
            response = stream_client.put_messages(stream_id, put_messages_details)

            logger.info(f"Published {len(messages)} messages to stream {stream_id}")
            return True

        except Exception as e:
            logger.error(f"Error publishing to stream: {str(e)}")
            return False


class RemediationLogger:
    """Logger for remediation actions with streaming support"""

    def __init__(self, oci_client: OCIClient):
        self.oci_client = oci_client
        self.remediation_stream_id = os.getenv('REMEDIATION_STREAM_OCID')

    def log_action(self, action_type: str, resource_id: str, details: Dict[str, Any],
                   success: bool, error_message: Optional[str] = None):
        """Log remediation action to stream and local logs"""

        log_entry = {
            'timestamp': self._get_timestamp(),
            'action_type': action_type,
            'resource_id': resource_id,
            'success': success,
            'details': details,
            'error_message': error_message
        }

        # Log locally
        if success:
            logger.info(f"Remediation action successful: {action_type} on {resource_id}")
        else:
            logger.error(f"Remediation action failed: {action_type} on {resource_id} - {error_message}")

        # Log to stream
        if self.remediation_stream_id:
            try:
                messages = [
                    oci.streaming.models.PutMessagesDetailsEntry(
                        key=resource_id.encode('utf-8'),
                        value=json.dumps(log_entry).encode('utf-8')
                    )
                ]
                self.oci_client.publish_to_stream(self.remediation_stream_id, messages)
            except Exception as e:
                logger.error(f"Failed to log to remediation stream: {str(e)}")

    @staticmethod
    def _get_timestamp() -> str:
        """Get current timestamp in ISO format"""
        from datetime import datetime
        return datetime.utcnow().isoformat() + 'Z'


class RemediationPolicy:
    """Policy engine for remediation decisions"""

    def __init__(self):
        self.enable_auto_remediation = os.getenv('ENABLE_AUTO_REMEDIATION', 'true').lower() == 'true'
        self.dry_run_mode = os.getenv('DRY_RUN_MODE', 'false').lower() == 'true'
        self.max_attempts = int(os.getenv('MAX_REMEDIATION_ATTEMPTS', '3'))

    def should_remediate(self, resource_type: str, action_type: str,
                        attempt_count: int = 1) -> tuple[bool, str]:
        """
        Determine if remediation should proceed
        Returns: (should_proceed, reason)
        """

        if not self.enable_auto_remediation:
            return False, "Auto-remediation is disabled"

        if attempt_count > self.max_attempts:
            return False, f"Max attempts ({self.max_attempts}) exceeded"

        if self.dry_run_mode:
            logger.info(f"DRY RUN: Would perform {action_type} on {resource_type}")
            return False, "Running in dry-run mode"

        return True, "Remediation approved"


def parse_alarm_notification(event_data: Dict[str, Any]) -> Dict[str, Any]:
    """Parse OCI alarm notification from event"""
    try:
        # Extract alarm details from notification
        body = event_data.get('body', {})
        if isinstance(body, str):
            body = json.loads(body)

        alarm_details = {
            'alarm_id': body.get('alarmId'),
            'alarm_name': body.get('title', ''),
            'severity': body.get('severity', 'WARNING'),
            'metric_namespace': body.get('metricNamespace', ''),
            'metric_name': body.get('metricName', ''),
            'resource_id': body.get('resourceId', ''),
            'timestamp': body.get('timestamp', ''),
            'message': body.get('body', ''),
            'current_value': body.get('currentValue'),
            'threshold': body.get('threshold')
        }

        return alarm_details

    except Exception as e:
        logger.error(f"Error parsing alarm notification: {str(e)}")
        return {}


def get_resource_tags(client: OCIClient, resource_id: str, resource_type: str) -> Dict[str, str]:
    """Get tags for a resource to check remediation policies"""
    try:
        tags = {}

        if resource_type == 'instance':
            instance = client.get_instance_details(resource_id)
            if instance:
                tags = instance.freeform_tags or {}

        return tags

    except Exception as e:
        logger.error(f"Error getting resource tags: {str(e)}")
        return {}
