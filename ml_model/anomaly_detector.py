import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from typing import List, Dict, Tuple
import os

class AnomalyDetector:
    """
    AI model for detecting anomalous/malicious network traffic
    using Isolation Forest algorithm.
    """
    
    def __init__(self, model_path: str = None, scaler_path: str = None, threshold: float = 0.7):
        self.model_path = model_path or "ml_model/models/anomaly_detector.pkl"
        self.scaler_path = scaler_path or "ml_model/models/scaler.pkl"
        self.threshold = threshold
        
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        
    def train(self, flow_logs, contamination: float = 0.1):
        """
        Train the Isolation Forest model on flow logs.
        
        Args:
            flow_logs: List of dicts or DataFrame with network flow data
            contamination: Expected proportion of anomalies (0.01 = 1%)
        """
        from ml_model.feature_extractor import FeatureExtractor
        import pandas as pd
        
        extractor = FeatureExtractor()
        
        # Convert to list of dicts if DataFrame
        if isinstance(flow_logs, pd.DataFrame):
            flow_logs_list = flow_logs.to_dict('records')
        else:
            flow_logs_list = flow_logs
        
        # Extract features
        feature_vectors = []
        for flow_dict in flow_logs_list:
            features = extractor.extract_features(flow_dict)
            feature_vectors.append(features)
        
        X = np.array(feature_vectors)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100,
            max_samples='auto'
        )
        self.model.fit(X_scaled)
        
        self.is_trained = True
        
        # Save model
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)
        
        print(f"Model trained and saved to {self.model_path}")
    
    def load_model(self):
        """Load pre-trained model and scaler."""
        try:
            self.model = joblib.load(self.model_path)
            self.scaler = joblib.load(self.scaler_path)
            self.is_trained = True
            print(f"Model loaded from {self.model_path}")
        except FileNotFoundError:
            print("Model not found. Please train the model first.")
            self.is_trained = False
    
    def predict(self, flow_logs: List[Dict]) -> Tuple[List[bool], List[float]]:
        """
        Predict if flow logs are anomalies.
        
        Returns:
            Tuple of (is_anomaly_list, anomaly_scores)
        """
        if not self.is_trained:
            self.load_model()
        
        if not self.is_trained:
            raise ValueError("Model not trained or loaded")
        
        from ml_model.feature_extractor import FeatureExtractor
        
        extractor = FeatureExtractor()
        X = extractor.extract_batch_features(flow_logs)
        X_scaled = self.scaler.transform(X)
        
        # Get anomaly scores (negative = anomaly, positive = normal)
        anomaly_scores = self.model.score_samples(X_scaled)
        
        # Convert to probability-like scores (0 = normal, 1 = anomaly)
        # Isolation Forest returns negative scores for anomalies
        normalized_scores = (anomaly_scores - anomaly_scores.min()) / (anomaly_scores.max() - anomaly_scores.min() + 1e-8)
        anomaly_probabilities = 1 - normalized_scores
        
        # Classify based on threshold
        is_anomaly = [prob >= self.threshold for prob in anomaly_probabilities]
        
        return is_anomaly, anomaly_probabilities.tolist()
    
    def detect_threat(self, flow_log: Dict) -> Dict:
        """
        Detect if a single flow log represents a threat.
        Returns detailed threat information.
        """
        is_anomaly, scores = self.predict([flow_log])
        
        threat_level = "HIGH" if scores[0] >= 0.8 else "MEDIUM" if scores[0] >= 0.6 else "LOW"
        
        return {
            "is_threat": is_anomaly[0],
            "threat_score": scores[0],
            "threat_level": threat_level,
            "src_ip": flow_log.get('src_ip'),
            "dst_ip": flow_log.get('dst_ip'),
            "dst_port": flow_log.get('dst_port'),
            "protocol": flow_log.get('protocol')
        }

