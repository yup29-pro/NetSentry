from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
from app.config import settings
from app.detection.utils import is_ip_private

class SuspiciousIPDetector:
    """
    Identifies connections involving known blocklisted IPs, anomalous public connection bursts,
    and repeated high-frequency connection attempts from unknown public addresses.
    """
    def __init__(self, blocklist: List[str] = None):
        self.blocklist = set(blocklist or settings.IP_BLOCKLIST)
        # Tracking frequency from external IPs
        self.ip_activity: Dict[str, List[datetime]] = defaultdict(list)

    def process_packet(self, packet_meta: dict) -> Optional[dict]:
        src_ip = packet_meta.get("source_ip")
        dst_ip = packet_meta.get("destination_ip")
        timestamp = packet_meta.get("timestamp", datetime.utcnow())

        # Check blocklist
        for ip, role in [(src_ip, "Source"), (dst_ip, "Destination")]:
            if ip in self.blocklist:
                return {
                    "category": "Suspicious IP",
                    "severity": "CRITICAL",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "description": f"{role} IP {ip} is present in the active threat intelligence blocklist.",
                    "detection_rule": "RULE_IP_BLOCKLIST_MATCH",
                    "evidence": {
                        "matched_ip": ip,
                        "role": role,
                        "protocol": packet_meta.get("protocol"),
                        "port": packet_meta.get("destination_port")
                    }
                }

        # Track connection frequency for public source IPs
        if src_ip and not is_ip_private(src_ip):
            cutoff = timestamp - timedelta(seconds=10)
            events = [t for t in self.ip_activity[src_ip] if t > cutoff]
            events.append(timestamp)
            self.ip_activity[src_ip] = events

            if len(events) > 80:  # Excessive connection attempts from a single public IP
                return {
                    "category": "Suspicious IP",
                    "severity": "MEDIUM",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "description": f"Excessive connection requests ({len(events)} in 10s) from public IP {src_ip}.",
                    "detection_rule": "RULE_PUBLIC_IP_CONNECTION_FLOOD",
                    "evidence": {
                        "requests_count": len(events),
                        "window_seconds": 10,
                        "is_private": False
                    }
                }

        return None
