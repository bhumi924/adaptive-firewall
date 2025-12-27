"""
Startup script for the Adaptive Firewall System.
Can start API, Dashboard, or Worker individually or all together.
"""
import sys
import subprocess
import argparse

def start_api():
    """Start the FastAPI backend."""
    print("Starting API server...")
    subprocess.run([
        sys.executable, "-m", "uvicorn",
        "backend.main:app",
        "--host", "0.0.0.0",
        "--port", "8000",
        "--reload"
    ])

def start_dashboard():
    """Start the Streamlit dashboard."""
    print("Starting Streamlit dashboard...")
    subprocess.run([
        sys.executable, "-m", "streamlit",
        "run", "dashboard/streamlit_app.py",
        "--server.port", "8501",
        "--server.address", "0.0.0.0"
    ])

def start_worker():
    """Start the background worker."""
    print("Starting background worker...")
    subprocess.run([sys.executable, "backend/worker.py"])

def main():
    parser = argparse.ArgumentParser(description="Start Adaptive Firewall components")
    parser.add_argument(
        "component",
        choices=["api", "dashboard", "worker", "all"],
        help="Component to start"
    )
    
    args = parser.parse_args()
    
    if args.component == "api":
        start_api()
    elif args.component == "dashboard":
        start_dashboard()
    elif args.component == "worker":
        start_worker()
    elif args.component == "all":
        print("Starting all components...")
        print("Note: Use docker-compose for running all components together")
        print("Or run each component in separate terminals:")
        print("  python start.py api")
        print("  python start.py dashboard")
        print("  python start.py worker")

if __name__ == "__main__":
    main()

