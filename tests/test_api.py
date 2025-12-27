"""
Tests for API endpoints.
"""
import pytest
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def test_root():
    """Test root endpoint."""
    response = client.get("/")
    assert response.status_code == 200
    assert "message" in response.json()

def test_health():
    """Test health check endpoint."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_get_threats():
    """Test getting threats."""
    response = client.get("/api/v1/threats")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

def test_get_stats():
    """Test getting statistics."""
    response = client.get("/api/v1/monitoring/stats")
    assert response.status_code == 200
    assert "total_threats" in response.json()

def test_get_alerts():
    """Test getting alerts."""
    response = client.get("/api/v1/monitoring/alerts")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

def test_get_firewall_rules():
    """Test getting firewall rules."""
    response = client.get("/api/v1/firewall/rules")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

