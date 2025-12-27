import pandas as pd
import numpy as np
from typing import Dict, List

class FeatureExtractor:
    """
    Extracts features from network flow logs for anomaly detection.
    Focuses on healthcare cloud traffic patterns.
    """
    
    def __init__(self):
        self.protected_ports = [443, 8080, 5432, 27017]  # HTTPS, app, PostgreSQL, MongoDB
        self.healthcare_service_ports = [443, 8443, 9090]
    
    def extract_features(self, flow_log: Dict) -> np.ndarray:
        """
        Extract features from a single flow log entry.
        
        Features:
        - Duration, bytes, packets
        - Protocol type
        - Port numbers
        - Geographic patterns
        - Time-based patterns
        - Connection frequency
        """
        features = []
        
        # Basic flow characteristics
        duration = flow_log.get('duration', 0)
        src_bytes = flow_log.get('src_bytes', 0)
        dst_bytes = flow_log.get('dst_bytes', 0)
        src_packets = flow_log.get('src_packets', 0)
        dst_packets = flow_log.get('dst_packets', 0)
        
        # Rate features
        bytes_per_second = dst_bytes / duration if duration > 0 else 0
        packets_per_second = (src_packets + dst_packets) / duration if duration > 0 else 0
        
        # Protocol encoding (TCP=1, UDP=2, ICMP=3, etc.)
        protocol_map = {'tcp': 1, 'udp': 2, 'icmp': 3, 'other': 0}
        protocol = protocol_map.get(flow_log.get('protocol', 'other').lower(), 0)
        
        # Port features
        src_port = flow_log.get('src_port', 0)
        dst_port = flow_log.get('dst_port', 0)
        is_protected_port = 1 if dst_port in self.protected_ports else 0
        is_healthcare_port = 1 if dst_port in self.healthcare_service_ports else 0
        
        # IP-based features (simplified - would use GeoIP in production)
        src_ip = flow_log.get('src_ip', '0.0.0.0')
        dst_ip = flow_log.get('dst_ip', '0.0.0.0')
        is_private_ip = 1 if self._is_private_ip(src_ip) else 0
        
        # Time-based features
        timestamp = flow_log.get('timestamp', pd.Timestamp.now())
        if isinstance(timestamp, str):
            timestamp = pd.to_datetime(timestamp)
        elif not isinstance(timestamp, pd.Timestamp):
            timestamp = pd.Timestamp.now()
            
        hour_of_day = timestamp.hour
        day_of_week = timestamp.dayofweek
        is_business_hours = 1 if 9 <= hour_of_day <= 17 else 0
        is_weekend = 1 if day_of_week >= 5 else 0
        
        # Connection pattern features
        connection_state = flow_log.get('connection_state', '')
        is_established = 1 if connection_state.lower() == 'established' else 0
        
        # Compile feature vector
        features = [
            duration,
            src_bytes,
            dst_bytes,
            src_packets,
            dst_packets,
            bytes_per_second,
            packets_per_second,
            protocol,
            src_port,
            dst_port,
            is_protected_port,
            is_healthcare_port,
            is_private_ip,
            hour_of_day / 24.0,  # Normalized
            day_of_week / 7.0,   # Normalized
            is_business_hours,
            is_weekend,
            is_established
        ]
        
        return np.array(features, dtype=np.float32)
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range."""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            first = int(parts[0])
            second = int(parts[1])
            
            # Private IP ranges
            if first == 10:
                return True
            if first == 172 and 16 <= second <= 31:
                return True
            if first == 192 and second == 168:
                return True
            return False
        except:
            return False
    
    def extract_batch_features(self, flow_logs: List[Dict]) -> np.ndarray:
        """Extract features from multiple flow logs."""
        feature_vectors = [self.extract_features(log) for log in flow_logs]
        return np.array(feature_vectors)

