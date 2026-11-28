import pytest
from datetime import datetime, timedelta
from app.detection.port_scan import PortScanDetector
from app.detection.suspicious_ip import SuspiciousIPDetector
from app.detection.traffic_anomaly import TrafficAnomalyDetector
from app.detection.syn_detection import SYNFloodDetector
from app.detection.dns_anomaly import DNSAnomalyDetector
from app.detection.utils import is_ip_private, classify_direction

def test_ip_classification():
    assert is_ip_private("192.168.1.1") is True
    assert is_ip_private("10.0.0.5") is True
    assert is_ip_private("172.16.0.2") is True
    assert is_ip_private("127.0.0.1") is True
    assert is_ip_private("8.8.8.8") is False
    assert is_ip_private("93.184.216.34") is False

def test_traffic_direction_classification():
    local_ips = ["192.168.1.100", "127.0.0.1"]
    assert classify_direction("192.168.1.100", "8.8.8.8", local_ips) == "OUTBOUND"
    assert classify_direction("8.8.8.8", "192.168.1.100", local_ips) == "INBOUND"
    assert classify_direction("192.168.1.100", "127.0.0.1", local_ips) == "LOCAL"

def test_port_scan_detection():
    detector = PortScanDetector(port_threshold=10, window_seconds=5)
    now = datetime.utcnow()
    alert = None
    # Simulate scanning 12 different ports rapidly from single IP
    for port in range(12):
        pkt = {
            "source_ip": "10.0.0.42",
            "destination_ip": "192.168.1.1",
            "destination_port": 80 + port,
            "timestamp": now + timedelta(milliseconds=port * 100)
        }
        res = detector.process_packet(pkt)
        if res:
            alert = res

    assert alert is not None
    assert alert["category"] == "Port Scan"
    assert alert["source_ip"] == "10.0.0.42"
    assert alert["evidence"]["unique_ports_count"] >= 10

def test_suspicious_ip_blocklist_detection():
    blocklist = ["198.51.100.4"]
    detector = SuspiciousIPDetector(blocklist=blocklist)
    pkt = {
        "source_ip": "198.51.100.4",
        "destination_ip": "192.168.1.50",
        "protocol": "TCP",
        "destination_port": 443,
        "timestamp": datetime.utcnow()
    }
    alert = detector.process_packet(pkt)
    assert alert is not None
    assert alert["category"] == "Suspicious IP"
    assert alert["severity"] == "CRITICAL"
    assert "blocklist" in alert["description"].lower()

def test_syn_flood_detection():
    detector = SYNFloodDetector(syn_threshold=15, window_seconds=5)
    now = datetime.utcnow()
    alert = None
    for i in range(20):
        pkt = {
            "source_ip": "192.0.2.1",
            "destination_ip": "192.168.1.10",
            "protocol": "TCP",
            "tcp_flags": "S",
            "destination_port": 80,
            "timestamp": now + timedelta(milliseconds=i * 50)
        }
        res = detector.process_packet(pkt)
        if res:
            alert = res

    assert alert is not None
    assert alert["category"] == "SYN Flood"
    assert alert["source_ip"] == "192.0.2.1"
    assert alert["evidence"]["syn_packets_in_window"] >= 15

def test_dns_tunnel_long_domain_detection():
    detector = DNSAnomalyDetector(max_domain_len=40)
    long_tunnel_domain = "a"*50 + ".malicious-dns-exfil.com"
    pkt = {
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "protocol": "DNS",
        "destination_port": 53,
        "dns_query": long_tunnel_domain,
        "timestamp": datetime.utcnow()
    }
    alert = detector.process_packet(pkt)
    assert alert is not None
    assert alert["category"] == "DNS Anomaly"
    assert alert["severity"] == "HIGH"
    assert alert["evidence"]["domain_length"] > 40
