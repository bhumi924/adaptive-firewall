"""
Tests for ML model components.
"""
import pytest
import pandas as pd
from datetime import datetime
from ml_model.feature_extractor import FeatureExtractor
from ml_model.anomaly_detector import AnomalyDetector

def test_feature_extractor():
    """Test feature extraction."""
    extractor = FeatureExtractor()
    
    flow_log = {
        'src_ip': '10.0.0.1',
        'dst_ip': '10.0.0.100',
        'src_port': 54321,
        'dst_port': 443,
        'protocol': 'tcp',
        'duration': 5.0,
        'src_bytes': 1000,
        'dst_bytes': 2000,
        'src_packets': 10,
        'dst_packets': 20,
        'connection_state': 'ESTABLISHED',
        'timestamp': datetime.now()
    }
    
    features = extractor.extract_features(flow_log)
    assert len(features) == 19
    assert features[0] == 5.0  # duration
    assert features[8] == 443  # dst_port

def test_feature_extractor_batch():
    """Test batch feature extraction."""
    extractor = FeatureExtractor()
    
    flow_logs = [
        {
            'src_ip': '10.0.0.1',
            'dst_ip': '10.0.0.100',
            'src_port': 54321,
            'dst_port': 443,
            'protocol': 'tcp',
            'duration': 5.0,
            'src_bytes': 1000,
            'dst_bytes': 2000,
            'src_packets': 10,
            'dst_packets': 20,
            'connection_state': 'ESTABLISHED',
            'timestamp': datetime.now()
        },
        {
            'src_ip': '10.0.0.2',
            'dst_ip': '10.0.0.100',
            'src_port': 54322,
            'dst_port': 80,
            'protocol': 'tcp',
            'duration': 3.0,
            'src_bytes': 800,
            'dst_bytes': 1600,
            'src_packets': 8,
            'dst_packets': 16,
            'connection_state': 'ESTABLISHED',
            'timestamp': datetime.now()
        }
    ]
    
    features = extractor.extract_batch_features(flow_logs)
    assert features.shape[0] == 2
    assert features.shape[1] == 19

def test_anomaly_detector_initialization():
    """Test anomaly detector initialization."""
    detector = AnomalyDetector(threshold=0.7)
    assert detector.threshold == 0.7
    assert not detector.is_trained

def test_anomaly_detector_train():
    """Test model training."""
    detector = AnomalyDetector()
    
    # Generate sample data
    flow_logs = []
    for i in range(100):
        flow_logs.append({
            'src_ip': f'10.0.0.{i % 10}',
            'dst_ip': '10.0.0.100',
            'src_port': 50000 + i,
            'dst_port': 443,
            'protocol': 'tcp',
            'duration': 5.0,
            'src_bytes': 1000,
            'dst_bytes': 2000,
            'src_packets': 10,
            'dst_packets': 20,
            'connection_state': 'ESTABLISHED',
            'timestamp': datetime.now()
        })
    
    detector.train(flow_logs, contamination=0.1)
    assert detector.is_trained

