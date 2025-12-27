from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Optional
from datetime import datetime, timedelta
from backend.models.database import get_db, Threat, Alert, SystemMetrics, FirewallRule
from backend.models.schemas import AlertResponse, SystemMetricsResponse, StatsResponse

router = APIRouter(prefix="/api/v1/monitoring", tags=["monitoring"])

@router.get("/stats", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)):
    """Get system statistics."""
    total_threats = db.query(func.count(Threat.id)).scalar() or 0
    blocked_threats = db.query(func.count(Threat.id)).filter(Threat.is_blocked == True).scalar() or 0
    active_rules = db.query(func.count(FirewallRule.id)).filter(FirewallRule.is_active == True).scalar() or 0
    
    recent_alerts = db.query(func.count(Alert.id)).filter(
        Alert.created_at >= datetime.utcnow() - timedelta(hours=24)
    ).scalar() or 0
    
    # Calculate metrics
    recent_metrics = db.query(SystemMetrics).filter(
        SystemMetrics.metric_type.in_(['DETECTION_ACCURACY', 'RESPONSE_SPEED', 'RISK_REDUCTION']),
        SystemMetrics.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).all()
    
    detection_accuracy = None
    avg_response_time = None
    risk_reduction = None
    
    for metric in recent_metrics:
        if metric.metric_type == 'DETECTION_ACCURACY':
            detection_accuracy = metric.metric_value
        elif metric.metric_type == 'RESPONSE_SPEED':
            avg_response_time = metric.metric_value
        elif metric.metric_type == 'RISK_REDUCTION':
            risk_reduction = metric.metric_value
    
    return StatsResponse(
        total_threats=total_threats,
        blocked_threats=blocked_threats,
        active_rules=active_rules,
        recent_alerts=recent_alerts,
        detection_accuracy=detection_accuracy,
        avg_response_time_ms=avg_response_time,
        risk_reduction_percent=risk_reduction
    )

@router.get("/alerts", response_model=List[AlertResponse])
def get_alerts(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    severity: Optional[str] = Query(None),
    is_read: Optional[bool] = Query(None),
    db: Session = Depends(get_db)
):
    """Get recent alerts."""
    query = db.query(Alert)
    
    if severity:
        query = query.filter(Alert.severity == severity.upper())
    
    if is_read is not None:
        query = query.filter(Alert.is_read == is_read)
    
    alerts = query.order_by(Alert.created_at.desc()).offset(skip).limit(limit).all()
    return alerts

@router.get("/metrics", response_model=List[SystemMetricsResponse])
def get_metrics(
    metric_type: Optional[str] = Query(None),
    hours: int = Query(24, ge=1, le=168),
    db: Session = Depends(get_db)
):
    """Get system metrics."""
    query = db.query(SystemMetrics).filter(
        SystemMetrics.timestamp >= datetime.utcnow() - timedelta(hours=hours)
    )
    
    if metric_type:
        query = query.filter(SystemMetrics.metric_type == metric_type)
    
    metrics = query.order_by(SystemMetrics.timestamp.desc()).all()
    return metrics

@router.post("/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, db: Session = Depends(get_db)):
    """Mark an alert as read."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        return {"success": False, "message": "Alert not found"}
    
    alert.is_read = True
    db.commit()
    return {"success": True, "message": "Alert marked as read"}

