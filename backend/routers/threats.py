from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from backend.models.database import get_db, Threat
from backend.models.schemas import ThreatResponse
from backend.services.threat_detection import ThreatDetectionService
from datetime import datetime, timedelta

router = APIRouter(prefix="/api/v1/threats", tags=["threats"])

@router.get("", response_model=List[ThreatResponse])
def get_threats(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    threat_level: Optional[str] = Query(None),
    is_blocked: Optional[bool] = Query(None),
    db: Session = Depends(get_db)
):
    """Get list of detected threats."""
    query = db.query(Threat)
    
    if threat_level:
        query = query.filter(Threat.threat_level == threat_level.upper())
    
    if is_blocked is not None:
        query = query.filter(Threat.is_blocked == is_blocked)
    
    query = query.order_by(Threat.detected_at.desc())
    
    threats = query.offset(skip).limit(limit).all()
    return threats

@router.get("/{threat_id}", response_model=ThreatResponse)
def get_threat(threat_id: int, db: Session = Depends(get_db)):
    """Get threat by ID."""
    threat = db.query(Threat).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    return threat

@router.post("/analyze")
def analyze_flow_log(flow_log: dict, db: Session = Depends(get_db)):
    """Analyze a flow log for threats."""
    service = ThreatDetectionService()
    result = service.analyze_flow_log(flow_log, db)
    return result

@router.get("/stats/summary")
def get_threat_stats(db: Session = Depends(get_db)):
    """Get threat statistics."""
    service = ThreatDetectionService()
    stats = service.get_threat_statistics(db)
    return stats

