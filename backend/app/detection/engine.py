from typing import List, Dict, Any, Optional
from datetime import datetime
from app.detection.port_scan import PortScanDetector
from app.detection.suspicious_ip import SuspiciousIPDetector
from app.detection.traffic_anomaly import TrafficAnomalyDetector
from app.detection.syn_detection import SYNFloodDetector
from app.detection.dns_anomaly import DNSAnomalyDetector
from app.alerts.manager import AlertManager

class DetectionEngine:
    """
    Coordinates modular threat detection rules.
    Runs each packet metadata dictionary through all active detectors and dispatches alerts to AlertManager.
    """
    def __init__(self, alert_manager: Optional[AlertManager] = None):
        self.alert_manager = alert_manager or AlertManager()
        self.port_scan_detector = PortScanDetector()
        self.suspicious_ip_detector = SuspiciousIPDetector()
        self.traffic_anomaly_detector = TrafficAnomalyDetector()
        self.syn_flood_detector = SYNFloodDetector()
        self.dns_anomaly_detector = DNSAnomalyDetector()

    def analyze_packet(self, packet_meta: Dict[str, Any]) -> List[Dict[str, Any]]:
        generated_alerts = []
        detectors = [
            self.port_scan_detector,
            self.suspicious_ip_detector,
            self.traffic_anomaly_detector,
            self.syn_flood_detector,
            self.dns_anomaly_detector,
        ]

        for detector in detectors:
            try:
                alert_raw = detector.process_packet(packet_meta)
                if alert_raw:
                    # Enrich alert with metadata
                    if "timestamp" not in alert_raw:
                        alert_raw["timestamp"] = packet_meta.get("timestamp", datetime.utcnow())
                    
                    managed_alert = self.alert_manager.record_alert(alert_raw)
                    if managed_alert:  # True if not deduplicated
                        generated_alerts.append(managed_alert)
            except Exception as e:
                # Keep engine resilient
                pass

        return generated_alerts
