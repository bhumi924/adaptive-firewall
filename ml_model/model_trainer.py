"""
Script to train the anomaly detection model on sample or real flow log data.
"""
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from ml_model.anomaly_detector import AnomalyDetector
from config.config import settings

def generate_sample_data(n_samples: int = 1000, anomaly_ratio: float = 0.1) -> pd.DataFrame:
    """
    Generate sample flow log data for training/testing.
    In production, this would be replaced with real VPC Flow Logs.
    """
    np.random.seed(42)
    
    flow_logs = []
    n_anomalies = int(n_samples * anomaly_ratio)
    
    for i in range(n_samples):
        is_anomaly = i < n_anomalies
        
        if is_anomaly:
            # Anomalous traffic patterns
            duration = np.random.exponential(0.5)  # Very short or very long
            src_bytes = np.random.lognormal(15, 2)  # Unusual byte counts
            dst_bytes = np.random.lognormal(12, 2)
            src_packets = int(np.random.exponential(100))
            dst_packets = int(np.random.exponential(100))
            src_port = np.random.choice([80, 443, 22, 3389, 5900])  # Common attack ports
            dst_port = np.random.choice([5432, 27017, 3306])  # Database ports (targeted)
            protocol = np.random.choice(['tcp', 'udp'])
            src_ip = f"{np.random.randint(100, 200)}.{np.random.randint(0, 255)}.{np.random.randint(0, 255)}.{np.random.randint(0, 255)}"
        else:
            # Normal traffic patterns
            duration = np.random.uniform(1, 300)
            src_bytes = np.random.lognormal(10, 1)
            dst_bytes = np.random.lognormal(10, 1)
            src_packets = int(np.random.poisson(50))
            dst_packets = int(np.random.poisson(50))
            src_port = np.random.randint(32768, 65535)  # Ephemeral ports
            dst_port = np.random.choice([443, 80, 8080])  # Common service ports
            protocol = 'tcp'
            src_ip = f"10.{np.random.randint(0, 255)}.{np.random.randint(0, 255)}.{np.random.randint(1, 254)}"
        
        timestamp = datetime.now() - timedelta(hours=np.random.randint(0, 720))
        connection_state = np.random.choice(['ESTABLISHED', 'TIME_WAIT', 'CLOSE_WAIT', 'SYN_SENT'])
        
        flow_logs.append({
            'timestamp': timestamp,
            'src_ip': src_ip,
            'dst_ip': '10.0.0.100',  # Healthcare server
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'duration': duration,
            'src_bytes': int(src_bytes),
            'dst_bytes': int(dst_bytes),
            'src_packets': src_packets,
            'dst_packets': dst_packets,
            'connection_state': connection_state
        })
    
    return pd.DataFrame(flow_logs)

def main():
    """Train the anomaly detection model."""
    print("Generating sample training data...")
    training_data = generate_sample_data(n_samples=5000, anomaly_ratio=0.1)
    
    print(f"Training data shape: {training_data.shape}")
    print(f"Training anomaly detector model...")
    
    detector = AnomalyDetector(
        model_path=settings.ML_MODEL_PATH,
        scaler_path=settings.FEATURE_SCALER_PATH,
        threshold=settings.ANOMALY_THRESHOLD
    )
    
    detector.train(training_data, contamination=0.1)
    
    print("Model training completed!")
    print(f"Model saved to: {settings.ML_MODEL_PATH}")
    print(f"Scaler saved to: {settings.FEATURE_SCALER_PATH}")

if __name__ == "__main__":
    main()

