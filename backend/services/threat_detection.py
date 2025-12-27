from typing import List, Dict
from ml_model.anomaly_detector import AnomalyDetector
from config.config import settings
from backend.models.database import Threat, Alert, SystemMetrics
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import json

class ThreatDetectionService:
    """Service for detecting threats using ML model."""
    
    def __init__(self):
        self.detector = AnomalyDetector(
            model_path=settings.ML_MODEL_PATH,
            scaler_path=settings.FEATURE_SCALER_PATH,
            threshold=settings.ANOMALY_THRESHOLD
        )
        # Try to load model if exists
        try:
            self.detector.load_model()
        except:
            print("Model not loaded. Please train the model first.")
    
    def analyze_flow_log(self, flow_log: Dict, db: Session) -> Dict:
        """
        Analyze a single flow log and detect threats.
        Returns threat detection result and saves to database if threat detected.
        """
        try:
            threat_info = self.detector.detect_threat(flow_log)
            
            if threat_info['is_threat']:
                # Save threat to database
                threat = Threat(
                    src_ip=threat_info['src_ip'],
                    dst_ip=threat_info['dst_ip'],
                    dst_port=threat_info['dst_port'],
                    protocol=threat_info['protocol'],
                    threat_score=threat_info['threat_score'],
                    threat_level=threat_info['threat_level'],
                    description=f"Anomaly detected: {threat_info['threat_level']} threat"
                )
                db.add(threat)
                db.commit()
                db.refresh(threat)
                
                # Create alert
                alert = Alert(
                    alert_type='THREAT_DETECTED',
                    severity=threat_info['threat_level'],
                    message=f"Threat detected from {threat_info['src_ip']}",
                    metadata=json.dumps(threat_info)
                )
                db.add(alert)
                db.commit()
                
                threat_info['threat_id'] = threat.id
                return threat_info
            
            return threat_info
            
        except Exception as e:
            print(f"Error in threat detection: {e}")
            return {'is_threat': False, 'error': str(e)}
    
    def analyze_batch(self, flow_logs: List[Dict], db: Session) -> List[Dict]:
        """Analyze multiple flow logs."""
        results = []
        for log in flow_logs:
            result = self.analyze_flow_log(log, db)
            results.append(result)
        return results
    
    def get_threat_statistics(self, db: Session) -> Dict:
        """Get threat detection statistics."""
        from sqlalchemy import func
        
        total_threats = db.query(func.count(Threat.id)).scalar() or 0
        blocked_threats = db.query(func.count(Threat.id)).filter(Threat.is_blocked == True).scalar() or 0
        high_threats = db.query(func.count(Threat.id)).filter(Threat.threat_level == 'HIGH').scalar() or 0
        
        # Calculate detection accuracy (simplified - would need ground truth data)
        recent_threats = db.query(Threat).filter(
            Threat.detected_at >= datetime.utcnow() - timedelta(days=1)
        ).all()
        
        if recent_threats:
            avg_score = sum(t.threat_score for t in recent_threats) / len(recent_threats)
        else:
            avg_score = 0.0
        
        return {
            'total_threats': total_threats,
            'blocked_threats': blocked_threats,
            'high_threats': high_threats,
            'average_threat_score': avg_score
        }

