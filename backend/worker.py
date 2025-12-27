"""
Background worker for continuous threat monitoring.
Processes VPC Flow Logs and detects threats in real-time.
"""
import time
import schedule
from datetime import datetime
from aws_integration.vpc_flow_logs import VPCFlowLogsReader
from backend.services.threat_detection import ThreatDetectionService
from backend.services.firewall_manager import FirewallManagerService
from backend.models.database import SessionLocal, init_db
from config.config import settings
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def monitor_flow_logs():
    """Monitor VPC Flow Logs and detect threats."""
    logger.info("Starting flow log monitoring...")
    
    db = SessionLocal()
    try:
        # Initialize services
        flow_log_reader = VPCFlowLogsReader()
        threat_service = ThreatDetectionService()
        firewall_service = FirewallManagerService()
        
        # Get recent flow logs (last 5 minutes)
        # Note: Update log_group_name with your actual CloudWatch log group
        log_group_name = f"/aws/vpc/flowlogs"
        
        try:
            flow_logs = flow_log_reader.get_recent_flow_logs(log_group_name, minutes=5)
            logger.info(f"Retrieved {len(flow_logs)} flow logs")
        except Exception as e:
            logger.warning(f"Could not retrieve flow logs from AWS: {e}")
            logger.info("Using sample data for testing...")
            # Fallback: use sample data or skip
            return
        
        if not flow_logs:
            logger.info("No new flow logs to process")
            return
        
        # Analyze flow logs for threats
        threats_detected = 0
        threats_blocked = 0
        
        for flow_log in flow_logs:
            threat_result = threat_service.analyze_flow_log(flow_log, db)
            
            if threat_result.get('is_threat'):
                threats_detected += 1
                logger.warning(f"Threat detected: {threat_result}")
                
                # Auto-block if enabled and threat level is high
                if settings.AUTO_BLOCK_ENABLED and threat_result.get('threat_level') == 'HIGH':
                    block_result = firewall_service.block_ip(
                        ip_address=threat_result['src_ip'],
                        port=threat_result.get('dst_port'),
                        protocol=threat_result.get('protocol'),
                        reason=f"Auto-blocked: {threat_result['threat_level']} threat detected",
                        duration_hours=settings.BLOCK_DURATION_HOURS,
                        db=db
                    )
                    
                    if block_result.get('success'):
                        threats_blocked += 1
                        logger.info(f"Auto-blocked IP: {threat_result['src_ip']}")
        
        logger.info(f"Monitoring complete: {threats_detected} threats detected, {threats_blocked} blocked")
        
    except Exception as e:
        logger.error(f"Error in flow log monitoring: {e}", exc_info=True)
    finally:
        db.close()

def cleanup_expired_rules():
    """Cleanup expired firewall rules."""
    logger.info("Cleaning up expired firewall rules...")
    
    db = SessionLocal()
    try:
        firewall_service = FirewallManagerService()
        count = firewall_service.cleanup_expired_rules(db)
        if count > 0:
            logger.info(f"Removed {count} expired firewall rules")
    except Exception as e:
        logger.error(f"Error cleaning up rules: {e}")
    finally:
        db.close()

def main():
    """Main worker loop."""
    logger.info("Starting Adaptive Firewall Worker...")
    
    # Initialize database
    init_db()
    
    # Schedule tasks
    # Monitor flow logs every 5 minutes
    schedule.every(5).minutes.do(monitor_flow_logs)
    
    # Cleanup expired rules every hour
    schedule.every().hour.do(cleanup_expired_rules)
    
    # Run initial monitoring
    monitor_flow_logs()
    
    # Main loop
    while True:
        schedule.run_pending()
        time.sleep(60)  # Check every minute

if __name__ == "__main__":
    main()

