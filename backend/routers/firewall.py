from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
from backend.models.database import get_db, FirewallRule
from backend.models.schemas import FirewallRuleCreate, FirewallRuleResponse
from backend.services.firewall_manager import FirewallManagerService

router = APIRouter(prefix="/api/v1/firewall", tags=["firewall"])

@router.post("/block")
def block_ip(rule: FirewallRuleCreate, db: Session = Depends(get_db)):
    """Block an IP address."""
    service = FirewallManagerService()
    result = service.block_ip(
        ip_address=rule.ip_address,
        port=rule.port,
        protocol=rule.protocol,
        reason=rule.reason,
        duration_hours=rule.duration_hours,
        db=db
    )
    
    if not result['success']:
        raise HTTPException(status_code=400, detail=result['message'])
    
    return result

@router.post("/unblock/{ip_address}")
def unblock_ip(ip_address: str, db: Session = Depends(get_db)):
    """Unblock an IP address."""
    service = FirewallManagerService()
    result = service.unblock_ip(ip_address, db)
    
    if not result['success']:
        raise HTTPException(status_code=400, detail=result['message'])
    
    return result

@router.get("/rules", response_model=List[FirewallRuleResponse])
def get_rules(db: Session = Depends(get_db)):
    """Get all active firewall rules."""
    service = FirewallManagerService()
    rules = service.get_active_rules(db)
    return rules

@router.post("/cleanup")
def cleanup_expired_rules(db: Session = Depends(get_db)):
    """Cleanup expired firewall rules."""
    service = FirewallManagerService()
    count = service.cleanup_expired_rules(db)
    return {"cleaned_up": count, "message": f"Removed {count} expired rules"}

