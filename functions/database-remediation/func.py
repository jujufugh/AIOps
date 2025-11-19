"""
OCI AIOps - Database Remediation Function
Handles automated remediation for database issues
"""

import io
import json
import logging
import sys
import time
from typing import Dict, Any

import oci
from fdk import response

# Add common utilities to path
sys.path.insert(0, '/function/common')
from oci_utils import OCIClient, RemediationLogger, RemediationPolicy, parse_alarm_notification

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class DatabaseRemediator:
    """Handles database remediation actions"""

    def __init__(self):
        self.oci_client = OCIClient()
        self.logger = RemediationLogger(self.oci_client)
        self.policy = RemediationPolicy()

    def handle_high_cpu(self, db_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high CPU on Autonomous Database"""

        should_proceed, reason = self.policy.should_remediate('autonomous_database', 'cpu_scale')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Get Autonomous Database details
            try:
                adb = self.oci_client.autonomous_db_client.get_autonomous_database(db_id).data
            except Exception:
                logger.error(f"Could not find Autonomous Database {db_id}")
                return {'status': 'error', 'message': 'Database not found'}

            current_cpus = adb.cpu_core_count
            is_auto_scaling = adb.is_auto_scaling_enabled

            if is_auto_scaling:
                logger.info(f"Auto-scaling already enabled for {db_id}")
                return {
                    'status': 'info',
                    'message': 'Auto-scaling is already enabled'
                }

            # Enable auto-scaling
            logger.info(f"Enabling auto-scaling for Autonomous Database {db_id}")

            update_details = oci.database.models.UpdateAutonomousDatabaseDetails(
                is_auto_scaling_enabled=True
            )

            self.oci_client.autonomous_db_client.update_autonomous_database(
                db_id,
                update_details
            )

            self.logger.log_action(
                'adb_enable_autoscaling',
                db_id,
                {
                    'reason': 'high_cpu',
                    'current_cpus': current_cpus,
                    'cpu_value': alarm_details.get('current_value')
                },
                True
            )

            return {
                'status': 'success',
                'action': 'enable_auto_scaling',
                'message': f'Auto-scaling enabled for database {db_id}'
            }

        except Exception as e:
            error_msg = f"Error handling high CPU: {str(e)}"
            logger.error(error_msg)
            self.logger.log_action('adb_high_cpu', db_id, alarm_details, False, error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_connections(self, db_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high database connection count"""

        should_proceed, reason = self.policy.should_remediate('database', 'connection_management')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            logger.info(f"High connection count on database {db_id}")

            # In a real implementation, this would:
            # 1. Query database for long-running or idle connections
            # 2. Terminate idle connections
            # 3. Restart connection pooling if configured
            # 4. Scale up database if needed

            self.logger.log_action(
                'db_high_connections_alert',
                db_id,
                {
                    'reason': 'high_connections',
                    'connection_count': alarm_details.get('current_value'),
                    'threshold': alarm_details.get('threshold')
                },
                True
            )

            return {
                'status': 'notification',
                'message': 'Manual intervention recommended',
                'recommendations': [
                    'Review and terminate idle connections',
                    'Check application connection pool settings',
                    'Consider scaling database if sustained',
                    'Review query performance for long-running queries'
                ]
            }

        except Exception as e:
            error_msg = f"Error handling high connections: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_storage(self, db_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high storage utilization"""

        should_proceed, reason = self.policy.should_remediate('autonomous_database', 'storage_expansion')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Get Autonomous Database details
            try:
                adb = self.oci_client.autonomous_db_client.get_autonomous_database(db_id).data
            except Exception:
                return {'status': 'error', 'message': 'Database not found'}

            current_storage_tb = adb.data_storage_size_in_tbs
            is_auto_scaling_storage = adb.is_auto_scaling_for_storage_enabled

            if is_auto_scaling_storage:
                logger.info(f"Storage auto-scaling already enabled for {db_id}")
                return {
                    'status': 'info',
                    'message': 'Storage auto-scaling is already enabled'
                }

            # Enable storage auto-scaling
            logger.info(f"Enabling storage auto-scaling for {db_id}")

            update_details = oci.database.models.UpdateAutonomousDatabaseDetails(
                is_auto_scaling_for_storage_enabled=True
            )

            self.oci_client.autonomous_db_client.update_autonomous_database(
                db_id,
                update_details
            )

            self.logger.log_action(
                'adb_enable_storage_autoscaling',
                db_id,
                {
                    'reason': 'high_storage',
                    'current_storage_tb': current_storage_tb
                },
                True
            )

            return {
                'status': 'success',
                'action': 'enable_storage_auto_scaling',
                'message': f'Storage auto-scaling enabled for database {db_id}'
            }

        except Exception as e:
            error_msg = f"Error handling high storage: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_database_down(self, db_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle database unavailability"""

        should_proceed, reason = self.policy.should_remediate('autonomous_database', 'restart')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Get Autonomous Database details
            try:
                adb = self.oci_client.autonomous_db_client.get_autonomous_database(db_id).data
            except Exception:
                return {'status': 'error', 'message': 'Database not found'}

            state = adb.lifecycle_state

            if state == 'STOPPED':
                logger.info(f"Starting stopped Autonomous Database {db_id}")

                self.oci_client.autonomous_db_client.start_autonomous_database(db_id)

                # Wait for database to start
                start_time = time.time()
                while time.time() - start_time < 300:  # 5 minutes max
                    adb = self.oci_client.autonomous_db_client.get_autonomous_database(db_id).data
                    if adb.lifecycle_state == 'AVAILABLE':
                        break
                    time.sleep(10)

                self.logger.log_action(
                    'adb_start',
                    db_id,
                    {'reason': 'database_down', 'previous_state': state},
                    True
                )

                return {
                    'status': 'success',
                    'action': 'start',
                    'message': f'Autonomous Database {db_id} started successfully'
                }

            else:
                return {
                    'status': 'info',
                    'message': f'Database state is {state}, investigating...'
                }

        except Exception as e:
            error_msg = f"Error handling database down: {str(e)}"
            logger.error(error_msg)
            self.logger.log_action('adb_start', db_id, alarm_details, False, error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_response_time(self, db_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high database response time"""

        try:
            logger.info(f"High response time detected for database {db_id}")

            # In a real implementation, this would:
            # 1. Query AWR/ASH reports for slow queries
            # 2. Identify and kill long-running queries
            # 3. Gather SQL performance diagnostics
            # 4. Recommend index creation or query optimization

            self.logger.log_action(
                'db_high_response_time_alert',
                db_id,
                {
                    'reason': 'high_response_time',
                    'response_time': alarm_details.get('current_value')
                },
                True
            )

            return {
                'status': 'notification',
                'message': 'Performance investigation recommended',
                'recommendations': [
                    'Review AWR/ASH reports',
                    'Identify slow-running queries',
                    'Check for missing indexes',
                    'Review database statistics',
                    'Consider enabling query result caching'
                ]
            }

        except Exception as e:
            error_msg = f"Error handling high response time: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}


def handler(ctx, data: io.BytesIO = None):
    """Main function handler"""

    try:
        # Parse input
        body = json.loads(data.getvalue())
        logger.info(f"Received event: {json.dumps(body)}")

        # Parse alarm notification
        alarm_details = parse_alarm_notification(body)

        # Determine remediation type
        metric_name = alarm_details.get('metric_name', '').lower()
        resource_id = alarm_details.get('resource_id', '')

        if not resource_id:
            return response.Response(
                ctx,
                response_data={'error': 'No resource ID in alarm'},
                headers={"Content-Type": "application/json"}
            )

        # Initialize remediator
        remediator = DatabaseRemediator()

        # Route to appropriate handler
        result = {}
        if 'cpu' in metric_name:
            result = remediator.handle_high_cpu(resource_id, alarm_details)
        elif 'connection' in metric_name or 'session' in metric_name:
            result = remediator.handle_high_connections(resource_id, alarm_details)
        elif 'storage' in metric_name:
            result = remediator.handle_high_storage(resource_id, alarm_details)
        elif 'status' in metric_name or 'available' in metric_name:
            result = remediator.handle_database_down(resource_id, alarm_details)
        elif 'response' in metric_name or 'latency' in metric_name:
            result = remediator.handle_high_response_time(resource_id, alarm_details)
        else:
            result = {
                'status': 'unknown',
                'message': f'Unknown metric type: {metric_name}'
            }

        return response.Response(
            ctx,
            response_data=json.dumps(result),
            headers={"Content-Type": "application/json"}
        )

    except Exception as e:
        logger.error(f"Error in handler: {str(e)}")
        return response.Response(
            ctx,
            response_data=json.dumps({'error': str(e)}),
            headers={"Content-Type": "application/json"},
            status_code=500
        )
