from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.routers import threats, firewall, monitoring
from backend.models.database import init_db
import uvicorn
from config.config import settings

app = FastAPI(
    title="Adaptive Firewall API",
    description="AI-based adaptive firewall system for healthcare cloud",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(threats.router)
app.include_router(firewall.router)
app.include_router(monitoring.router)

@app.on_event("startup")
async def startup_event():
    """Initialize database on startup."""
    try:
        init_db()
        print("Database initialized")
    except Exception as e:
        print(f"Warning: Database initialization failed: {e}")
        print("API will run but database features may not work. Please ensure PostgreSQL is running.")

@app.get("/")
def root():
    """Root endpoint."""
    return {
        "message": "Adaptive Firewall API",
        "version": "1.0.0",
        "docs": "/docs"
    }

@app.get("/health")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}

if __name__ == "__main__":
    uvicorn.run(
        "backend.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=True
    )

