from typing import List, Dict, Optional
from aws_integration.security_groups import SecurityGroupManager
from aws_integration.cloudwatch import CloudWatchLogger
from backend.models.database import FirewallRule, Threat, Alert
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from config.config import settings
import json

class FirewallManagerService:
    """Service for managing firewall rules."""
    
    def __init__(self):
        self.sg_manager = SecurityGroupManager()
        self.cloudwatch = CloudWatchLogger()
    
    def block_ip(self, ip_address: str, port: Optional[int] = None, 
                 protocol: str = 'tcp', reason: str = "Threat detected",
                 duration_hours: Optional[int] = None, db: Session = None) -> Dict:
        """
        Block an IP address by updating firewall rules.
        """
        try:
            duration = duration_hours or settings.BLOCK_DURATION_HOURS
            expires_at = datetime.utcnow() + timedelta(hours=duration) if duration > 0 else None
            
            # Try to block using Network ACL (more effective)
            success = self.sg_manager.add_block_rule_to_nacl(ip_address)
            
            if not success:
                # Fallback to security group
                success = self.sg_manager.block_ip(ip_address, port, protocol, reason)
            
            if success:
                # Save rule to database
                if db:
                    rule = FirewallRule(
                        ip_address=ip_address,
                        port=port,
                        protocol=protocol,
                        action='BLOCK',
                        reason=reason,
                        expires_at=expires_at,
                        is_active=True
                    )
                    db.add(rule)
                    db.commit()
                    db.refresh(rule)
                    
                    # Update threat status
                    db.query(Threat).filter(Threat.src_ip == ip_address).update({
                        'is_blocked': True,
                        'blocked_at': datetime.utcnow()
                    })
                    db.commit()
                    
                    # Create alert
                    alert = Alert(
                        alert_type='FIREWALL_ACTION',
                        severity='INFO',
                        message=f"Blocked IP: {ip_address}",
                        metadata=json.dumps({'ip': ip_address, 'port': port, 'reason': reason})
                    )
                    db.add(alert)
                    db.commit()
                
                # Log to CloudWatch
                self.cloudwatch.log_firewall_action('BLOCK', ip_address, {
                    'port': port,
                    'protocol': protocol,
                    'reason': reason
                })
                
                return {
                    'success': True,
                    'message': f'IP {ip_address} blocked successfully',
                    'rule_id': rule.id if db else None
                }
            else:
                return {
                    'success': False,
                    'message': f'Failed to block IP {ip_address}'
                }
                
        except Exception as e:
            print(f"Error blocking IP: {e}")
            return {
                'success': False,
                'message': str(e)
            }
    
    def unblock_ip(self, ip_address: str, db: Session = None) -> Dict:
        """Unblock an IP address."""
        try:
            success = self.sg_manager.unblock_ip(ip_address)
            
            if success and db:
                # Update rule in database
                db.query(FirewallRule).filter(
                    FirewallRule.ip_address == ip_address,
                    FirewallRule.is_active == True
                ).update({'is_active': False})
                db.commit()
                
                # Log to CloudWatch
                self.cloudwatch.log_firewall_action('UNBLOCK', ip_address)
            
            return {
                'success': success,
                'message': f'IP {ip_address} unblocked' if success else f'Failed to unblock IP {ip_address}'
            }
        except Exception as e:
            return {
                'success': False,
                'message': str(e)
            }
    
    def get_active_rules(self, db: Session) -> List[FirewallRule]:
        """Get all active firewall rules."""
        return db.query(FirewallRule).filter(
            FirewallRule.is_active == True
        ).all()
    
    def cleanup_expired_rules(self, db: Session) -> int:
        """Remove expired firewall rules."""
        expired_rules = db.query(FirewallRule).filter(
            FirewallRule.is_active == True,
            FirewallRule.expires_at < datetime.utcnow()
        ).all()
        
        count = 0
        for rule in expired_rules:
            self.unblock_ip(rule.ip_address, db)
            count += 1
        
        return count

