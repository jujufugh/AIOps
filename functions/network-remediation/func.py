"""
OCI AIOps - Network Remediation Function
Handles automated remediation for network issues
"""

import io
import json
import logging
import sys
from typing import Dict, Any, List

import oci
from fdk import response

# Add common utilities to path
sys.path.insert(0, '/function/common')
from oci_utils import OCIClient, RemediationLogger, RemediationPolicy, parse_alarm_notification

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class NetworkRemediator:
    """Handles network remediation actions"""

    def __init__(self):
        self.oci_client = OCIClient()
        self.logger = RemediationLogger(self.oci_client)
        self.policy = RemediationPolicy()

    def handle_unhealthy_lb_backends(self, lb_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle unhealthy load balancer backends"""

        should_proceed, reason = self.policy.should_remediate('load_balancer', 'backend_management')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Get load balancer details
            lb = self.oci_client.lb_client.get_load_balancer(lb_id).data

            unhealthy_backends = []

            # Check all backend sets
            for backend_set_name, backend_set in lb.backend_sets.items():
                for backend in backend_set.backends:
                    # Get backend health
                    try:
                        health = self.oci_client.lb_client.get_backend_health(
                            lb_id,
                            backend_set_name,
                            backend.name
                        ).data

                        if health.status != 'OK':
                            unhealthy_backends.append({
                                'backend_set': backend_set_name,
                                'backend_name': backend.name,
                                'ip': backend.ip_address,
                                'port': backend.port,
                                'status': health.status
                            })
                    except Exception as e:
                        logger.error(f"Error checking backend health: {str(e)}")

            if not unhealthy_backends:
                return {
                    'status': 'info',
                    'message': 'No unhealthy backends found'
                }

            logger.info(f"Found {len(unhealthy_backends)} unhealthy backends")

            # Strategy: Remove unhealthy backends temporarily
            removed_backends = []
            for backend_info in unhealthy_backends:
                try:
                    logger.info(f"Removing unhealthy backend: {backend_info['backend_name']}")

                    # Set backend to drain mode first
                    update_details = oci.load_balancer.models.UpdateBackendDetails(
                        weight=0,
                        backup=False,
                        drain=True,
                        offline=False
                    )

                    self.oci_client.lb_client.update_backend(
                        lb_id,
                        backend_info['backend_set'],
                        backend_info['backend_name'],
                        update_details
                    )

                    removed_backends.append(backend_info)

                except Exception as e:
                    logger.error(f"Error draining backend: {str(e)}")

            self.logger.log_action(
                'lb_drain_unhealthy_backends',
                lb_id,
                {
                    'unhealthy_count': len(unhealthy_backends),
                    'removed_count': len(removed_backends),
                    'backends': removed_backends
                },
                True
            )

            return {
                'status': 'success',
                'action': 'drain_unhealthy_backends',
                'message': f'Drained {len(removed_backends)} unhealthy backends',
                'backends': removed_backends
            }

        except Exception as e:
            error_msg = f"Error handling unhealthy backends: {str(e)}"
            logger.error(error_msg)
            self.logger.log_action('lb_backend_remediation', lb_id, alarm_details, False, error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_high_packet_loss(self, vcn_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle high packet loss in VCN"""

        try:
            logger.info(f"High packet loss detected in VCN {vcn_id}")

            # Get VCN details
            vcn = self.oci_client.network_client.get_vcn(vcn_id).data

            # In a real implementation, this would:
            # 1. Check route tables for misconfigurations
            # 2. Verify security lists and network security groups
            # 3. Check for subnet issues
            # 4. Verify internet gateway and NAT gateway health

            self.logger.log_action(
                'vcn_packet_loss_alert',
                vcn_id,
                {
                    'reason': 'high_packet_loss',
                    'packet_loss_percentage': alarm_details.get('current_value')
                },
                True
            )

            return {
                'status': 'notification',
                'message': 'Network investigation recommended',
                'recommendations': [
                    'Check route table configurations',
                    'Verify security list rules',
                    'Review network security group rules',
                    'Check for subnet connectivity issues',
                    'Verify gateway health (IGW, NAT, DRG)',
                    'Review VCN flow logs for dropped packets'
                ]
            }

        except Exception as e:
            error_msg = f"Error handling packet loss: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_security_list_violation(self, security_list_id: str, alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle security list violations or misconfigurations"""

        should_proceed, reason = self.policy.should_remediate('security_list', 'auto_correction')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            # Get security list
            sec_list = self.oci_client.network_client.get_security_list(security_list_id).data

            logger.info(f"Reviewing security list {sec_list.display_name}")

            # Check for overly permissive rules
            issues_found = []

            for rule in sec_list.ingress_security_rules:
                # Check for 0.0.0.0/0 on sensitive ports
                if rule.source == "0.0.0.0/0":
                    if rule.protocol == "6":  # TCP
                        tcp_options = rule.tcp_options
                        if tcp_options:
                            dest_port = tcp_options.destination_port_range
                            if dest_port:
                                # Check for common sensitive ports
                                sensitive_ports = [22, 3389, 1521, 3306, 5432]
                                if (dest_port.min in sensitive_ports or
                                    dest_port.max in sensitive_ports):
                                    issues_found.append({
                                        'type': 'overly_permissive',
                                        'protocol': 'TCP',
                                        'source': rule.source,
                                        'port_range': f"{dest_port.min}-{dest_port.max}",
                                        'severity': 'HIGH'
                                    })

            if issues_found:
                self.logger.log_action(
                    'security_list_violations_found',
                    security_list_id,
                    {'issues': issues_found},
                    True
                )

                return {
                    'status': 'alert',
                    'message': f'Found {len(issues_found)} security issues',
                    'issues': issues_found,
                    'recommendations': [
                        'Restrict source IP ranges for sensitive ports',
                        'Use Network Security Groups for fine-grained control',
                        'Implement bastion hosts for SSH/RDP access',
                        'Enable VCN flow logs for monitoring'
                    ]
                }
            else:
                return {
                    'status': 'info',
                    'message': 'No security issues found'
                }

        except Exception as e:
            error_msg = f"Error checking security list: {str(e)}"
            logger.error(error_msg)
            return {'status': 'error', 'message': error_msg}

    def handle_gateway_failure(self, gateway_id: str, gateway_type: str,
                              alarm_details: Dict[str, Any]) -> Dict[str, Any]:
        """Handle internet gateway or NAT gateway failures"""

        should_proceed, reason = self.policy.should_remediate('gateway', 'failover')
        if not should_proceed:
            return {'status': 'skipped', 'reason': reason}

        try:
            logger.info(f"Gateway failure detected: {gateway_id} (type: {gateway_type})")

            # In a real implementation, this would:
            # 1. Check gateway status and configuration
            # 2. Attempt to recreate gateway if needed
            # 3. Update route tables to use backup gateway
            # 4. Verify connectivity after failover

            self.logger.log_action(
                'gateway_failure_alert',
                gateway_id,
                {
                    'gateway_type': gateway_type,
                    'reason': 'gateway_failure'
                },
                True
            )

            return {
                'status': 'notification',
                'message': 'Gateway failure requires investigation',
                'recommendations': [
                    'Verify gateway configuration',
                    'Check for service limits',
                    'Review route table associations',
                    'Consider implementing redundant gateways',
                    'Check OCI service health dashboard'
                ]
            }

        except Exception as e:
            error_msg = f"Error handling gateway failure: {str(e)}"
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
        remediator = NetworkRemediator()

        # Route to appropriate handler
        result = {}
        if 'backend' in metric_name or 'unhealthy' in metric_name:
            result = remediator.handle_unhealthy_lb_backends(resource_id, alarm_details)
        elif 'packet' in metric_name or 'loss' in metric_name:
            result = remediator.handle_high_packet_loss(resource_id, alarm_details)
        elif 'security' in metric_name:
            result = remediator.handle_security_list_violation(resource_id, alarm_details)
        elif 'gateway' in metric_name:
            gateway_type = alarm_details.get('gateway_type', 'internet')
            result = remediator.handle_gateway_failure(resource_id, gateway_type, alarm_details)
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
