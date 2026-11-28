import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.alerts.manager import AlertManager
from app.models.models import SecurityAlert
from app.database import SessionLocal

client = TestClient(app)

def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_interfaces_endpoint():
    response = client.get("/api/interfaces")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "name" in data[0]

def test_statistics_overview():
    response = client.get("/api/statistics/overview")
    assert response.status_code == 200
    data = response.json()
    assert "total_packets" in data
    assert "capture_status" in data
    assert "active_flows" in data

def test_alert_deduplication():
    manager = AlertManager(dedup_window_seconds=10)
    alert_raw = {
        "category": "Port Scan",
        "severity": "HIGH",
        "source_ip": "192.168.1.99",
        "destination_ip": "192.168.1.1",
        "description": "Port scan from 192.168.1.99",
        "detection_rule": "RULE_PORT_SCAN_HORIZONTAL_VERTICAL",
        "evidence": {"test": True}
    }
    # First record should succeed
    res1 = manager.record_alert(alert_raw)
    assert res1 is not None

    # Immediate second record should be suppressed by deduplication
    res2 = manager.record_alert(alert_raw)
    assert res2 is None

def test_pcap_analyzer_on_generated_file():
    from app.capture.pcap_analyzer import PCAPAnalyzer
    import os

    analyzer = PCAPAnalyzer()
    pcap_path = os.path.join("test_data", "port_scan.pcap")
    if os.path.exists(pcap_path):
        result = analyzer.analyze_pcap_file(pcap_path)
        assert result["summary"]["total_packets_analyzed"] > 0
        assert len(result["alerts"]) > 0
        assert any(a["category"] == "Port Scan" for a in result["alerts"])
