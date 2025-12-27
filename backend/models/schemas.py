from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime

class ThreatBase(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    threat_score: float
    threat_level: str

class ThreatCreate(ThreatBase):
    description: Optional[str] = None

class ThreatResponse(ThreatBase):
    id: int
    is_blocked: bool
    detected_at: datetime
    blocked_at: Optional[datetime] = None
    description: Optional[str] = None
    
    class Config:
        from_attributes = True

class FirewallRuleCreate(BaseModel):
    ip_address: str
    port: Optional[int] = None
    protocol: str = "tcp"
    reason: str
    duration_hours: Optional[int] = None

class FirewallRuleResponse(BaseModel):
    id: int
    ip_address: str
    port: Optional[int]
    protocol: str
    action: str
    reason: str
    created_at: datetime
    expires_at: Optional[datetime]
    is_active: bool
    aws_rule_id: Optional[str] = None
    
    class Config:
        from_attributes = True

class AlertResponse(BaseModel):
    id: int
    alert_type: str
    severity: str
    message: str
    metadata: Optional[str] = None
    created_at: datetime
    is_read: bool
    
    class Config:
        from_attributes = True

class SystemMetricsResponse(BaseModel):
    id: int
    metric_name: str
    metric_value: float
    metric_type: str
    timestamp: datetime
    metadata: Optional[str] = None
    
    class Config:
        from_attributes = True

class StatsResponse(BaseModel):
    total_threats: int
    blocked_threats: int
    active_rules: int
    recent_alerts: int
    detection_accuracy: Optional[float] = None
    avg_response_time_ms: Optional[float] = None
    risk_reduction_percent: Optional[float] = None

