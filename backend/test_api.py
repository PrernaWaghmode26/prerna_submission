"""
API Integration & Verification Test Suite for FastAPI Cyber Security Threat Engine.
"""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "online"
    print("[✓] Root endpoint test passed.")

def test_dashboard_endpoint():
    response = client.get("/api/dashboard")
    assert response.status_code == 200
    data = response.json()
    assert "totalLogs" in data
    assert "alertCount" in data
    assert "criticalUsers" in data
    assert "attackTypes" in data
    assert "recentAlerts" in data
    assert "topRiskyUsers" in data
    print(f"[✓] Dashboard endpoint test passed. Total logs: {data['totalLogs']}, Alerts: {data['alertCount']}")

def test_alerts_endpoint():
    response = client.get("/api/alerts")
    assert response.status_code == 200
    data = response.json()
    assert "alerts" in data
    assert isinstance(data["alerts"], list)
    print(f"[✓] Alerts endpoint test passed. Returned {len(data['alerts'])} alerts.")

def test_user_profile_endpoint():
    response = client.get("/api/users/U101")
    assert response.status_code == 200
    data = response.json()
    assert data["entity_id"] == "U101"
    assert "normal_login_time" in data
    assert "normal_device" in data
    assert "normal_location" in data
    assert "total_sessions" in data
    print(f"[✓] User profile endpoint test passed for U101.")

def test_predict_endpoint():
    sample_payload = {
        "rows": [
            {
                "entity_id": "U999",
                "entity_type": "user",
                "timestamp": "2026-07-26T14:00:00",
                "source_ip": "95.173.136.5",
                "geo_location": "Moscow, RU",
                "resource_accessed": "Admin_Panel",
                "auth_method": "Password",
                "session_duration": 120,
                "command_sequence": "login->elevate_privileges->dump_hashes->exfil",
                "device_fingerprint": "Unknown-KaliLinux",
                "label": "attack"
            }
        ]
    }
    response = client.post("/api/predict", json=sample_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["processed"] == 1
    assert len(data["alerts"]) == 1
    alert = data["alerts"][0]
    assert alert["risk"] >= 0.40
    assert len(alert["reasons"]) > 0
    print(f"[✓] Predict endpoint test passed. Risk: {alert['risk']}, Attack: {alert['attack_type']}, Reasons: {alert['reasons']}")

if __name__ == "__main__":
    print("Running Cyber AI Threat Engine Backend Tests...")
    test_root_endpoint()
    test_dashboard_endpoint()
    test_alerts_endpoint()
    test_user_profile_endpoint()
    test_predict_endpoint()
    print("All backend verification tests passed successfully!")
