import boto3
from datetime import datetime
from typing import Dict, Optional
from config.config import settings

class CloudWatchLogger:
    """
    Logs events and metrics to AWS CloudWatch.
    """
    
    def __init__(self, region_name: str = None):
        self.region_name = region_name or settings.AWS_REGION
        self.logs_client = boto3.client('logs', region_name=self.region_name)
        self.metrics_client = boto3.client('cloudwatch', region_name=self.region_name)
        self.log_group_name = '/adaptive-firewall/events'
        
    def ensure_log_group(self):
        """Ensure the log group exists."""
        try:
            self.logs_client.create_log_group(logGroupName=self.log_group_name)
        except self.logs_client.exceptions.ResourceAlreadyExistsException:
            pass
        except Exception as e:
            print(f"Error creating log group: {e}")
    
    def log_threat_detected(self, threat_data: Dict):
        """Log a detected threat."""
        self.ensure_log_group()
        
        try:
            log_message = f"THREAT_DETECTED: {threat_data}"
            
            self.logs_client.put_log_events(
                logGroupName=self.log_group_name,
                logStreamName='threats',
                logEvents=[{
                    'timestamp': int(datetime.now().timestamp() * 1000),
                    'message': log_message
                }]
            )
        except Exception as e:
            print(f"Error logging threat: {e}")
    
    def log_firewall_action(self, action: str, ip_address: str, details: Dict = None):
        """Log a firewall action."""
        self.ensure_log_group()
        
        try:
            log_message = f"FIREWALL_ACTION: {action} | IP: {ip_address}"
            if details:
                log_message += f" | Details: {details}"
            
            self.logs_client.put_log_events(
                logGroupName=self.log_group_name,
                logStreamName='firewall-actions',
                logEvents=[{
                    'timestamp': int(datetime.now().timestamp() * 1000),
                    'message': log_message
                }]
            )
        except Exception as e:
            print(f"Error logging firewall action: {e}")
    
    def put_metric(self, metric_name: str, value: float, unit: str = 'Count', 
                   dimensions: Dict = None):
        """Put a custom metric to CloudWatch."""
        try:
            metric_data = {
                'MetricName': metric_name,
                'Value': value,
                'Unit': unit,
                'Timestamp': datetime.now(),
                'Namespace': 'AdaptiveFirewall'
            }
            
            if dimensions:
                metric_data['Dimensions'] = [
                    {'Name': k, 'Value': v} for k, v in dimensions.items()
                ]
            
            self.metrics_client.put_metric_data(
                Namespace='AdaptiveFirewall',
                MetricData=[metric_data]
            )
        except Exception as e:
            print(f"Error putting metric: {e}")

