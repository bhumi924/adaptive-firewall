import boto3
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from config.config import settings

class VPCFlowLogsReader:
    """
    Reads and processes VPC Flow Logs from AWS CloudWatch Logs.
    """
    
    def __init__(self, region_name: str = None):
        self.region_name = region_name or settings.AWS_REGION
        self.logs_client = boto3.client('logs', region_name=self.region_name)
        
    def parse_flow_log_entry(self, log_line: str) -> Optional[Dict]:
        """
        Parse a VPC Flow Log entry.
        Format: version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
        """
        try:
            parts = log_line.split()
            if len(parts) < 14:
                return None
            
            return {
                'version': parts[0],
                'account_id': parts[1],
                'interface_id': parts[2],
                'src_ip': parts[3],
                'dst_ip': parts[4],
                'src_port': int(parts[5]) if parts[5] != '-' else 0,
                'dst_port': int(parts[6]) if parts[6] != '-' else 0,
                'protocol': parts[7],
                'packets': int(parts[8]) if parts[8] != '-' else 0,
                'bytes': int(parts[9]) if parts[9] != '-' else 0,
                'start_time': parts[10],
                'end_time': parts[11],
                'action': parts[12],
                'log_status': parts[13] if len(parts) > 13 else 'OK'
            }
        except Exception as e:
            print(f"Error parsing flow log entry: {e}")
            return None
    
    def get_flow_logs(self, log_group_name: str, hours_back: int = 1, limit: int = 1000) -> List[Dict]:
        """
        Retrieve VPC Flow Logs from CloudWatch Logs.
        
        Args:
            log_group_name: Name of the CloudWatch Log Group containing VPC Flow Logs
            hours_back: How many hours back to retrieve logs
            limit: Maximum number of log entries to return
        """
        try:
            # Calculate time range
            end_time = datetime.now()
            start_time = end_time - timedelta(hours=hours_back)
            
            start_timestamp = int(start_time.timestamp() * 1000)
            end_timestamp = int(end_time.timestamp() * 1000)
            
            # Get log streams
            streams_response = self.logs_client.describe_log_streams(
                logGroupName=log_group_name,
                orderBy='LastEventTime',
                descending=True,
                limit=50
            )
            
            log_entries = []
            
            # Get events from log streams
            for stream in streams_response.get('logStreams', []):
                stream_name = stream['logStreamName']
                
                response = self.logs_client.get_log_events(
                    logGroupName=log_group_name,
                    logStreamName=stream_name,
                    startTime=start_timestamp,
                    endTime=end_timestamp,
                    limit=min(limit, 10000)
                )
                
                for event in response.get('events', []):
                    parsed = self.parse_flow_log_entry(event['message'])
                    if parsed:
                        # Convert to standard format
                        parsed['timestamp'] = datetime.fromtimestamp(event['timestamp'] / 1000)
                        parsed['src_bytes'] = parsed.get('bytes', 0)  # Simplified
                        parsed['dst_bytes'] = parsed.get('bytes', 0)
                        parsed['src_packets'] = parsed.get('packets', 0)
                        parsed['dst_packets'] = parsed.get('packets', 0)
                        
                        # Calculate duration
                        try:
                            start = datetime.fromtimestamp(int(parsed['start_time']))
                            end = datetime.fromtimestamp(int(parsed['end_time']))
                            parsed['duration'] = (end - start).total_seconds()
                        except:
                            parsed['duration'] = 0
                        
                        parsed['connection_state'] = 'ESTABLISHED' if parsed['action'] == 'ACCEPT' else 'REJECTED'
                        
                        log_entries.append(parsed)
                        
                        if len(log_entries) >= limit:
                            return log_entries
            
            return log_entries
            
        except Exception as e:
            print(f"Error retrieving flow logs: {e}")
            return []
    
    def get_recent_flow_logs(self, log_group_name: str = None, minutes: int = 5) -> List[Dict]:
        """
        Get recent flow logs (convenience method).
        """
        if not log_group_name:
            # Default log group name pattern
            log_group_name = f"/aws/vpc/flowlogs"
        
        hours = max(1, minutes // 60)
        return self.get_flow_logs(log_group_name, hours_back=hours, limit=1000)

