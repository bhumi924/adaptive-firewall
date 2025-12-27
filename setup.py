"""
Setup script for initializing the Adaptive Firewall System.
"""
import os
import subprocess
import sys

def check_requirements():
    """Check if all requirements are installed."""
    try:
        import fastapi
        import streamlit
        import boto3
        import sklearn
        import pandas
        import numpy
        print("✓ All required packages are installed")
        return True
    except ImportError as e:
        print(f"✗ Missing package: {e}")
        print("Installing requirements...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        return True

def init_database():
    """Initialize the database."""
    print("Initializing database...")
    from backend.models.database import init_db
    init_db()
    print("✓ Database initialized")

def train_model():
    """Train the ML model."""
    print("Training ML model...")
    try:
        subprocess.check_call([sys.executable, "ml_model/model_trainer.py"])
        print("✓ Model trained successfully")
    except Exception as e:
        print(f"✗ Error training model: {e}")
        print("You can train the model later by running: python ml_model/model_trainer.py")

def create_env_file():
    """Create .env file if it doesn't exist."""
    if not os.path.exists(".env"):
        print("Creating .env file from template...")
        env_content = """# AWS Configuration
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_access_key_here
AWS_SECRET_ACCESS_KEY=your_secret_key_here
VPC_ID=vpc-xxxxxxxxx
SECURITY_GROUP_ID=sg-xxxxxxxxx

# Database Configuration
POSTGRES_USER=firewall_user
POSTGRES_PASSWORD=firewall_pass
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=firewall_db

MONGODB_URI=mongodb://localhost:27017/
MONGODB_DB=firewall_logs

# ML Model Configuration
ML_MODEL_PATH=ml_model/models/anomaly_detector.pkl
FEATURE_SCALER_PATH=ml_model/models/scaler.pkl
ANOMALY_THRESHOLD=0.7

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000

# Firewall Configuration
AUTO_BLOCK_ENABLED=true
BLOCK_DURATION_HOURS=24
"""
        with open(".env", "w") as f:
            f.write(env_content)
        print("✓ .env file created. Please update it with your AWS credentials.")
    else:
        print("✓ .env file already exists")

def main():
    print("=" * 50)
    print("Adaptive Firewall System - Setup")
    print("=" * 50)
    print()
    
    # Check and install requirements
    check_requirements()
    print()
    
    # Create .env file
    create_env_file()
    print()
    
    # Initialize database
    try:
        init_database()
    except Exception as e:
        print(f"⚠ Database initialization failed: {e}")
        print("Make sure PostgreSQL is running and configured in .env")
    print()
    
    # Train model
    train_choice = input("Train ML model now? (y/n): ").lower()
    if train_choice == 'y':
        train_model()
    else:
        print("Skipping model training. Run 'python ml_model/model_trainer.py' later.")
    print()
    
    print("=" * 50)
    print("Setup complete!")
    print("=" * 50)
    print()
    print("Next steps:")
    print("1. Update .env file with your AWS credentials")
    print("2. Start the API: python start.py api")
    print("3. Start the dashboard: python start.py dashboard")
    print("4. Start the worker: python start.py worker")
    print()
    print("Or use Docker Compose:")
    print("  docker-compose up -d")

if __name__ == "__main__":
    main()

