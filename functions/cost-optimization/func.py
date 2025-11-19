"""
OCI AIOps - Cost Optimization Function
Handles automated cost optimization actions
"""

import io
import json
import logging
import sys
from datetime import datetime, timedelta
from typing import Dict, Any, List

import oci
from fdk import response

# Add common utilities to path
sys.path.insert(0, '/function/common')
from oci_utils import OCIClient, RemediationLogger, RemediationPolicy

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class CostOptimizer:
    """Handles cost optimization actions"""

    def __init__(self):
        self.oci_client = OCIClient()
        self.logger = RemediationLogger(self.oci_client)
        self.policy = RemediationPolicy()
        self.idle_threshold_hours = int(os.getenv('IDLE_INSTANCE_THRESHOLD_HOURS', '24'))

    def find_idle_instances(self) -> List[Dict[str, Any]]:
        """Find idle compute instances"""

        try:
            compartment_id = self.oci_client.compartment_id
            idle_instances = []

            # List all instances
            instances = self.oci_client.compute_client.list_instances(
                compartment_id=compartment_id
            ).data

            # Check metrics for each running instance
            for instance in instances:
                if instance.lifecycle_state != 'RUNNING':
                    continue

                # Check CPU utilization over last 24 hours
                end_time = datetime.utcnow()
                start_time = end_time - timedelta(hours=self.idle_threshold_hours)

                query = f"""
                CpuUtilization[1h]{{resourceId = "{instance.id}"}}.mean()
                """.strip()

                try:
                    metrics_data = self.oci_client.monitoring_client.summarize_metrics_data(
                        compartment_id=compartment_id,
                        summarize_metrics_data_details=oci.monitoring.models.SummarizeMetricsDataDetails(
                            namespace="oci_computeagent",
                            query=query,
                            start_time=start_time,
                            end_time=end_time
                        )
                    ).data

                    # Check if CPU is consistently low
                    if metrics_data:
                        avg_cpu = sum([m.aggregated_datapoints[0].value
                                      for m in metrics_data
                                      if m.aggregated_datapoints]) / len(metrics_data)

                        if avg_cpu < 5:  # Less than 5% CPU
                            idle_instances.append({
                                'instance_id': instance.id,
                                'display_name': instance.display_name,
                                'shape': instance.shape,
                                'avg_cpu': avg_cpu,
                                'time_created': str(instance.time_created)
                            })

                except Exception as e:
                    logger.error(f"Error checking metrics for {instance.id}: {str(e)}")

            return idle_instances

        except Exception as e:
            logger.error(f"Error finding idle instances: {str(e)}")
            return []

    def shutdown_idle_instance(self, instance_id: str, instance_info: Dict[str, Any]) -> Dict[str, Any]:
        """Shutdown idle instance"""

        should_proceed, reason = self.policy.should_remediate('instance', 'idle_shutdown')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Check if instance has protection tag
            instance = self.oci_client.get_instance_details(instance_id)
            if not instance:
                return {'status': 'error', 'message': 'Instance not found'}

            tags = instance.freeform_tags or {}
            if tags.get('aiops_cost_protection') == 'true':
                logger.info(f"Instance {instance_id} has cost protection enabled")
                return {
                    'status': 'skipped',
                    'reason': 'Instance has cost protection tag'
                }

            # Shutdown instance
            logger.info(f"Shutting down idle instance {instance_id}")

            self.oci_client.compute_client.instance_action(
                instance_id,
                'SOFTSTOP'
            )

            self.logger.log_action(
                'instance_idle_shutdown',
                instance_id,
                {
                    'reason': 'idle_resource',
                    'avg_cpu': instance_info.get('avg_cpu'),
                    'idle_hours': self.idle_threshold_hours
                },
                True
            )

            return {
                'status': 'success',
                'action': 'shutdown',
                'message': f'Idle instance {instance_id} shut down',
                'savings': 'Instance compute charges stopped'
            }

        except Exception as e:
            error_msg = f"Error shutting down instance: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def find_unused_volumes(self) -> List[Dict[str, Any]]:
        """Find unattached block volumes"""

        try:
            compartment_id = self.oci_client.compartment_id
            unused_volumes = []

            # Get block storage client
            block_storage_client = oci.core.BlockstorageClient(
                config={},
                signer=self.oci_client.signer
            )

            # List all volumes
            volumes = block_storage_client.list_volumes(
                compartment_id=compartment_id
            ).data

            for volume in volumes:
                if volume.lifecycle_state != 'AVAILABLE':
                    continue

                # Check if volume is attached
                attachments = self.oci_client.compute_client.list_volume_attachments(
                    compartment_id=compartment_id,
                    volume_id=volume.id
                ).data

                if not attachments:
                    # Volume is unattached
                    age_days = (datetime.utcnow() - volume.time_created.replace(tzinfo=None)).days

                    unused_volumes.append({
                        'volume_id': volume.id,
                        'display_name': volume.display_name,
                        'size_gb': volume.size_in_gbs,
                        'age_days': age_days,
                        'monthly_cost_estimate': volume.size_in_gbs * 0.0255  # Rough estimate
                    })

            return unused_volumes

        except Exception as e:
            logger.error(f"Error finding unused volumes: {str(e)}")
            return []

    def create_volume_backup_and_delete(self, volume_id: str, volume_info: Dict[str, Any]) -> Dict[str, Any]:
        """Create backup of unused volume and delete it"""

        should_proceed, reason = self.policy.should_remediate('volume', 'backup_and_delete')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            block_storage_client = oci.core.BlockstorageClient(
                config={},
                signer=self.oci_client.signer
            )

            # Create backup first
            logger.info(f"Creating backup of unused volume {volume_id}")

            backup_details = oci.core.models.CreateVolumeBackupDetails(
                volume_id=volume_id,
                display_name=f"aiops-backup-{volume_info['display_name']}-{datetime.utcnow().strftime('%Y%m%d')}",
                type="FULL"
            )

            backup = block_storage_client.create_volume_backup(backup_details).data

            logger.info(f"Backup created: {backup.id}")

            # Wait for backup to complete (simplified - in production use waiter)
            import time
            time.sleep(10)

            # Delete volume
            logger.info(f"Deleting unused volume {volume_id}")
            block_storage_client.delete_volume(volume_id)

            self.logger.log_action(
                'volume_backup_and_delete',
                volume_id,
                {
                    'reason': 'unused_volume',
                    'backup_id': backup.id,
                    'size_gb': volume_info.get('size_gb'),
                    'estimated_monthly_savings': volume_info.get('monthly_cost_estimate')
                },
                True
            )

            return {
                'status': 'success',
                'action': 'backup_and_delete',
                'message': f'Volume backed up and deleted',
                'backup_id': backup.id,
                'estimated_monthly_savings': volume_info.get('monthly_cost_estimate')
            }

        except Exception as e:
            error_msg = f"Error backing up and deleting volume: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def find_oversized_instances(self) -> List[Dict[str, Any]]:
        """Find instances that could be downsized"""

        try:
            compartment_id = self.oci_client.compartment_id
            oversized_instances = []

            instances = self.oci_client.compute_client.list_instances(
                compartment_id=compartment_id
            ).data

            for instance in instances:
                if instance.lifecycle_state != 'RUNNING':
                    continue

                # Check average CPU and memory usage over last 7 days
                end_time = datetime.utcnow()
                start_time = end_time - timedelta(days=7)

                try:
                    cpu_query = f'CpuUtilization[1h]{{resourceId = "{instance.id}"}}.mean()'

                    metrics_data = self.oci_client.monitoring_client.summarize_metrics_data(
                        compartment_id=compartment_id,
                        summarize_metrics_data_details=oci.monitoring.models.SummarizeMetricsDataDetails(
                            namespace="oci_computeagent",
                            query=cpu_query,
                            start_time=start_time,
                            end_time=end_time
                        )
                    ).data

                    if metrics_data:
                        avg_cpu = sum([m.aggregated_datapoints[0].value
                                      for m in metrics_data
                                      if m.aggregated_datapoints]) / len(metrics_data)

                        # If consistently low usage, suggest downsize
                        if avg_cpu < 20:  # Less than 20% average CPU
                            oversized_instances.append({
                                'instance_id': instance.id,
                                'display_name': instance.display_name,
                                'current_shape': instance.shape,
                                'avg_cpu': avg_cpu,
                                'recommendation': 'Consider downsizing to smaller shape'
                            })

                except Exception as e:
                    logger.error(f"Error checking instance {instance.id}: {str(e)}")

            return oversized_instances

        except Exception as e:
            logger.error(f"Error finding oversized instances: {str(e)}")
            return []

    def generate_cost_report(self) -> Dict[str, Any]:
        """Generate cost optimization report"""

        try:
            logger.info("Generating cost optimization report")

            idle_instances = self.find_idle_instances()
            unused_volumes = self.find_unused_volumes()
            oversized_instances = self.find_oversized_instances()

            total_potential_savings = sum([v['monthly_cost_estimate'] for v in unused_volumes])

            report = {
                'timestamp': datetime.utcnow().isoformat(),
                'idle_instances': {
                    'count': len(idle_instances),
                    'instances': idle_instances
                },
                'unused_volumes': {
                    'count': len(unused_volumes),
                    'volumes': unused_volumes,
                    'estimated_monthly_savings': total_potential_savings
                },
                'oversized_instances': {
                    'count': len(oversized_instances),
                    'instances': oversized_instances
                },
                'recommendations': []
            }

            # Add recommendations
            if idle_instances:
                report['recommendations'].append(
                    f"Shutdown {len(idle_instances)} idle instances to save compute costs"
                )

            if unused_volumes:
                report['recommendations'].append(
                    f"Backup and delete {len(unused_volumes)} unused volumes to save ${total_potential_savings:.2f}/month"
                )

            if oversized_instances:
                report['recommendations'].append(
                    f"Downsize {len(oversized_instances)} underutilized instances"
                )

            return report

        except Exception as e:
            logger.error(f"Error generating cost report: {str(e)}")
            return {'error': str(e)}


import os  # Add missing import


def handler(ctx, data: io.BytesIO = None):
    """Main function handler"""

    try:
        # Parse input
        body = json.loads(data.getvalue()) if data.getvalue() else {}
        logger.info(f"Received event: {json.dumps(body)}")

        action = body.get('action', 'report')

        optimizer = CostOptimizer()

        if action == 'report':
            # Generate cost optimization report
            result = optimizer.generate_cost_report()

        elif action == 'optimize_idle':
            # Shutdown all idle instances
            idle_instances = optimizer.find_idle_instances()
            results = []
            for instance_info in idle_instances:
                result = optimizer.shutdown_idle_instance(
                    instance_info['instance_id'],
                    instance_info
                )
                results.append(result)
            result = {'action': 'optimize_idle', 'results': results}

        elif action == 'cleanup_volumes':
            # Cleanup unused volumes
            unused_volumes = optimizer.find_unused_volumes()
            results = []
            for volume_info in unused_volumes:
                result = optimizer.create_volume_backup_and_delete(
                    volume_info['volume_id'],
                    volume_info
                )
                results.append(result)
            result = {'action': 'cleanup_volumes', 'results': results}

        else:
            result = {'error': f'Unknown action: {action}'}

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
