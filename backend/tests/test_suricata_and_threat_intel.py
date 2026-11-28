import os
import json
import pytest
from app.suricata.eve_watcher import EveJsonWatcher
from app.suricata.detector import SuricataDetector
from app.threat_intel.feodo import FeodoTrackerClient
from app.threat_intel.urlhaus import URLhausClient
from app.alerts.manager import alert_manager

SAMPLE_EVE_ALERT = {
    "timestamp": "2026-11-28T10:15:22.123456+0000",
    "flow_id": 1234567890,
    "event_type": "alert",
    "src_ip": "198.51.100.15",
    "src_port": 44444,
    "dest_ip": "192.168.1.105",
    "dest_port": 80,
    "proto": "TCP",
    "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 2010935,
        "rev": 3,
        "signature": "ET SCAN Suspicious inbound to Oracle SQL port 1521",
        "category": "Potentially Bad Traffic",
        "severity": 2
    }
}

SAMPLE_EVE_DNS = {
    "timestamp": "2026-11-28T10:15:23.000000+0000",
    "event_type": "dns",
    "src_ip": "192.168.1.105",
    "dest_ip": "8.8.8.8",
    "proto": "UDP",
    "dns": {
        "type": "query",
        "id": 1001,
        "rrname": "suspicious-c2.malicious-domain.com",
        "rrtype": "A"
    }
}

def test_suricata_detector():
    status = SuricataDetector.get_suricata_status()
    assert "installed" in status
    assert "eve_json_path" in status

def test_eve_json_watcher_parsing():
    watcher = EveJsonWatcher("dummy_eve.json")
    parsed_alert = watcher.parse_eve_line(json.dumps(SAMPLE_EVE_ALERT))
    assert parsed_alert is not None
    assert parsed_alert["source"] == "SURICATA"
    assert parsed_alert["event_type"] == "alert"
    assert parsed_alert["source_ip"] == "198.51.100.15"
    assert parsed_alert["severity"] == "HIGH"
    assert "ET SCAN" in parsed_alert["description"]
    assert parsed_alert["detection_rule"] == "SID:2010935"

    parsed_dns = watcher.parse_eve_line(json.dumps(SAMPLE_EVE_DNS))
    assert parsed_dns is not None
    assert parsed_dns["event_type"] == "dns"
    assert parsed_dns["dns_query"] == "suspicious-c2.malicious-domain.com"

def test_threat_intel_feodo_lookup():
    client = FeodoTrackerClient()
    # Inject test indicator into cache
    client._cache["198.51.100.15"] = {
        "source": "Feodo Tracker (abuse.ch)",
        "malware": "QakBot C2",
        "confidence": 95
    }
    match = client.lookup("198.51.100.15")
    assert match is not None
    assert match["malware"] == "QakBot C2"
    assert client.lookup("8.8.8.8") is None

def test_unified_alert_ingestion_from_suricata():
    watcher = EveJsonWatcher("dummy.json")
    normalized = watcher.parse_eve_line(json.dumps(SAMPLE_EVE_ALERT))
    
    # Enrich and record through unified AlertManager
    res = alert_manager.record_alert(normalized)
    assert res is not None
    assert res["source"] == "SURICATA"
    assert res["severity"] == "HIGH"
    assert "ET SCAN" in res["description"]
