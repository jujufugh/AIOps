"""
OCI AIOps - Compute Remediation Function
Handles automated remediation for compute instance issues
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


class ComputeRemediator:
    """Handles compute instance remediation actions"""

    def __init__(self):
        self.oci_client = OCIClient()
        self.logger = RemediationLogger(self.oci_client)
        self.policy = RemediationPolicy()

    def handle_high_cpu(self, instance_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high CPU utilization"""

        should_proceed, reason = self.policy.should_remediate('instance', 'high_cpu_remediation')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            instance = self.oci_client.get_instance_details(instance_id)
            if not instance:
                return {'status': 'error', 'message': 'Instance not found'}

            # Check if instance has auto-restart tag
            tags = instance.freeform_tags or {}

            # Strategy 1: Restart instance if tagged for restart
            if tags.get('aiops_auto_restart') == 'true':
                logger.info(f"Restarting instance {instance_id} due to high CPU")

                self.oci_client.compute_client.instance_action(
                    instance_id,
                    'SOFTRESET'
                )

                self.logger.log_action(
                    'instance_restart',
                    instance_id,
                    {'reason': 'high_cpu', 'cpu_value': alarm_details.get('current_value')},
                    True
                )

                return {
                    'status': 'success',
                    'action': 'restart',
                    'message': f'Instance {instance_id} restarted due to high CPU'
                }

            # Strategy 2: Scale up if auto-scaling enabled
            elif tags.get('aiops_auto_scale') == 'true':
                return self._scale_instance(instance_id, instance, 'up')

            # Strategy 3: Send notification only
            else:
                logger.info(f"High CPU on {instance_id} - no auto-remediation configured")
                return {
                    'status': 'notification',
                    'message': 'Manual intervention required'
                }

        except Exception as e:
            error_msg = f"Error handling high CPU: {str(e)}"
            logger.error(error_msg)
            self.logger.log_action('instance_high_cpu', instance_id, alarm_details, False, error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_memory(self, instance_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high memory utilization"""

        should_proceed, reason = self.policy.should_remediate('instance', 'high_memory_remediation')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            instance = self.oci_client.get_instance_details(instance_id)
            if not instance:
                return {'status': 'error', 'message': 'Instance not found'}

            tags = instance.freeform_tags or {}

            # Attempt to scale up if auto-scaling enabled
            if tags.get('aiops_auto_scale') == 'true':
                return self._scale_instance(instance_id, instance, 'up')
            else:
                return {
                    'status': 'notification',
                    'message': 'Manual intervention required - consider scaling up'
                }

        except Exception as e:
            error_msg = f"Error handling high memory: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_instance_down(self, instance_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle instance down/stopped"""

        should_proceed, reason = self.policy.should_remediate('instance', 'instance_restart')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            instance = self.oci_client.get_instance_details(instance_id)
            if not instance:
                return {'status': 'error', 'message': 'Instance not found'}

            state = instance.lifecycle_state
            logger.info(f"Instance {instance_id} state: {state}")

            if state == 'STOPPED':
                # Start the instance
                logger.info(f"Starting stopped instance {instance_id}")

                self.oci_client.compute_client.instance_action(
                    instance_id,
                    'START'
                )

                # Wait for instance to start (max 60 seconds)
                start_time = time.time()
                while time.time() - start_time < 60:
                    instance = self.oci_client.get_instance_details(instance_id)
                    if instance.lifecycle_state == 'RUNNING':
                        break
                    time.sleep(5)

                self.logger.log_action(
                    'instance_start',
                    instance_id,
                    {'reason': 'instance_down', 'previous_state': state},
                    True
                )

                return {
                    'status': 'success',
                    'action': 'start',
                    'message': f'Instance {instance_id} started successfully'
                }

            elif state == 'STOPPING':
                return {
                    'status': 'waiting',
                    'message': 'Instance is stopping, will retry'
                }

            else:
                return {
                    'status': 'info',
                    'message': f'Instance state is {state}, no action needed'
                }

        except Exception as e:
            error_msg = f"Error handling instance down: {str(e)}"
            logger.error(error_msg)
            self.logger.log_action('instance_start', instance_id, alarm_details, False, error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_disk(self, instance_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high disk utilization"""

        should_proceed, reason = self.policy.should_remediate('instance', 'disk_cleanup')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # In a real implementation, this would:
            # 1. Connect to instance via bastion or run command
            # 2. Clean up temp files, logs, etc.
            # 3. Expand boot volume if needed

            logger.info(f"High disk usage on {instance_id} - cleanup recommended")

            self.logger.log_action(
                'disk_cleanup_notification',
                instance_id,
                {'reason': 'high_disk', 'disk_value': alarm_details.get('current_value')},
                True
            )

            return {
                'status': 'notification',
                'message': 'Manual disk cleanup required',
                'recommendations': [
                    'Clean up /tmp directory',
                    'Rotate and compress log files',
                    'Remove old package caches',
                    'Consider expanding boot volume'
                ]
            }

        except Exception as e:
            error_msg = f"Error handling high disk: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def _scale_instance(self, instance_id: str, instance: Any, direction: str) -> Dict[str, Any]:
        """Scale instance up or down"""

        try:
            current_shape = instance.shape
            logger.info(f"Scaling instance {instance_id} {direction} from shape {current_shape}")

            # Define shape progression (simplified)
            shape_progression = {
                'VM.Standard2.1': 'VM.Standard2.2',
                'VM.Standard2.2': 'VM.Standard2.4',
                'VM.Standard2.4': 'VM.Standard2.8',
            }

            if direction == 'up':
                new_shape = shape_progression.get(current_shape)
                if not new_shape:
                    return {
                        'status': 'error',
                        'message': f'No larger shape available for {current_shape}'
                    }

                # Stop instance
                self.oci_client.compute_client.instance_action(instance_id, 'STOP')

                # Wait for stop
                time.sleep(30)

                # Update shape
                update_details = oci.core.models.UpdateInstanceDetails(shape=new_shape)
                self.oci_client.compute_client.update_instance(instance_id, update_details)

                # Start instance
                self.oci_client.compute_client.instance_action(instance_id, 'START')

                self.logger.log_action(
                    'instance_scale_up',
                    instance_id,
                    {'old_shape': current_shape, 'new_shape': new_shape},
                    True
                )

                return {
                    'status': 'success',
                    'action': 'scale_up',
                    'message': f'Instance scaled from {current_shape} to {new_shape}'
                }

        except Exception as e:
            error_msg = f"Error scaling instance: {str(e)}"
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
        remediator = ComputeRemediator()

        # Route to appropriate handler
        result = {}
        if 'cpu' in metric_name:
            result = remediator.handle_high_cpu(resource_id, alarm_details)
        elif 'memory' in metric_name:
            result = remediator.handle_high_memory(resource_id, alarm_details)
        elif 'disk' in metric_name:
            result = remediator.handle_high_disk(resource_id, alarm_details)
        elif 'instance' in metric_name or 'status' in metric_name:
            result = remediator.handle_instance_down(resource_id, alarm_details)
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
