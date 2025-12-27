import os
from pydantic_settings import BaseSettings
from typing import Optional

class Settings(BaseSettings):
    # AWS Configuration
    AWS_REGION: str = os.getenv("AWS_REGION", "us-east-1")
    AWS_ACCESS_KEY_ID: Optional[str] = os.getenv("AWS_ACCESS_KEY_ID")
    AWS_SECRET_ACCESS_KEY: Optional[str] = os.getenv("AWS_SECRET_ACCESS_KEY")
    VPC_ID: str = os.getenv("VPC_ID", "")
    SECURITY_GROUP_ID: str = os.getenv("SECURITY_GROUP_ID", "")
    
    # Database Configuration
    POSTGRES_USER: str = os.getenv("POSTGRES_USER", "firewall_user")
    POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "firewall_pass")
    POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "localhost")
    POSTGRES_PORT: int = int(os.getenv("POSTGRES_PORT", "5432"))
    POSTGRES_DB: str = os.getenv("POSTGRES_DB", "firewall_db")
    
    MONGODB_URI: str = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
    MONGODB_DB: str = os.getenv("MONGODB_DB", "firewall_logs")
    
    # ML Model Configuration
    ML_MODEL_PATH: str = os.getenv("ML_MODEL_PATH", "ml_model/models/anomaly_detector.pkl")
    FEATURE_SCALER_PATH: str = os.getenv("FEATURE_SCALER_PATH", "ml_model/models/scaler.pkl")
    ANOMALY_THRESHOLD: float = float(os.getenv("ANOMALY_THRESHOLD", "0.7"))
    
    # API Configuration
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    
    # Healthcare Data Types to Protect
    PROTECTED_DATA_TYPES: list = [
        "EMR",  # Electronic Medical Records
        "LAB_RECORDS",
        "IOT_DEVICE_LOGS",
        "PATIENT_DATA",
        "PHI"  # Protected Health Information
    ]
    
    # Firewall Configuration
    AUTO_BLOCK_ENABLED: bool = os.getenv("AUTO_BLOCK_ENABLED", "true").lower() == "true"
    BLOCK_DURATION_HOURS: int = int(os.getenv("BLOCK_DURATION_HOURS", "24"))
    
    class Config:
        env_file = ".env"

settings = Settings()

