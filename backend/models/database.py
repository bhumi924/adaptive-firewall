from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
from config.config import settings

# Database URL
DATABASE_URL = f"postgresql://{settings.POSTGRES_USER}:{settings.POSTGRES_PASSWORD}@{settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}/{settings.POSTGRES_DB}"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

class Threat(Base):
    """Model for detected threats."""
    __tablename__ = "threats"
    
    id = Column(Integer, primary_key=True, index=True)
    src_ip = Column(String, index=True)
    dst_ip = Column(String)
    dst_port = Column(Integer)
    protocol = Column(String)
    threat_score = Column(Float)
    threat_level = Column(String)  # LOW, MEDIUM, HIGH
    is_blocked = Column(Boolean, default=False)
    detected_at = Column(DateTime, default=datetime.utcnow)
    blocked_at = Column(DateTime, nullable=True)
    description = Column(Text, nullable=True)
    
class FirewallRule(Base):
    """Model for firewall rules (blocks)."""
    __tablename__ = "firewall_rules"
    
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, index=True)
    port = Column(Integer, nullable=True)
    protocol = Column(String, default='tcp')
    action = Column(String)  # BLOCK, UNBLOCK
    reason = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    aws_rule_id = Column(String, nullable=True)

class Alert(Base):
    """Model for system alerts."""
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String)  # THREAT_DETECTED, FIREWALL_ACTION, SYSTEM_ERROR
    severity = Column(String)  # INFO, WARNING, CRITICAL
    message = Column(Text)
    metadata = Column(Text, nullable=True)  # JSON string
    created_at = Column(DateTime, default=datetime.utcnow)
    is_read = Column(Boolean, default=False)

class SystemMetrics(Base):
    """Model for system performance metrics."""
    __tablename__ = "system_metrics"
    
    id = Column(Integer, primary_key=True, index=True)
    metric_name = Column(String, index=True)
    metric_value = Column(Float)
    metric_type = Column(String)  # DETECTION_ACCURACY, RESPONSE_SPEED, RISK_REDUCTION
    timestamp = Column(DateTime, default=datetime.utcnow)
    metadata = Column(Text, nullable=True)

def get_db():
    """Dependency for getting database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    """Initialize database tables."""
    try:
        Base.metadata.create_all(bind=engine)
    except Exception as e:
        print(f"Database connection error: {e}")
        raise

