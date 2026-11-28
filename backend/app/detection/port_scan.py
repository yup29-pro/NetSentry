from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
from app.config import settings

class PortScanDetector:
    """
    Sliding window port scan detector.
    Tracks connection attempts from source IP to unique destination ports within a configurable window.
    """
    def __init__(self, port_threshold: int = None, window_seconds: int = None):
        self.port_threshold = port_threshold or settings.PORT_SCAN_PORT_THRESHOLD
        self.window_seconds = window_seconds or settings.PORT_SCAN_WINDOW_SECONDS
        # src_ip -> list of (timestamp, dst_port, dst_ip)
        self.history: Dict[str, List[tuple]] = defaultdict(list)

    def process_packet(self, packet_meta: dict) -> Optional[dict]:
        src_ip = packet_meta.get("source_ip")
        dst_port = packet_meta.get("destination_port")
        dst_ip = packet_meta.get("destination_ip")
        timestamp = packet_meta.get("timestamp", datetime.utcnow())

        if not src_ip or dst_port is None:
            return None

        # Clean old entries
        cutoff = timestamp - timedelta(seconds=self.window_seconds)
        attempts = [entry for entry in self.history[src_ip] if entry[0] > cutoff]
        attempts.append((timestamp, dst_port, dst_ip))
        self.history[src_ip] = attempts

        # Count unique ports
        unique_ports = {entry[1] for entry in attempts}
        targeted_hosts = {entry[2] for entry in attempts}

        if len(unique_ports) >= self.port_threshold:
            # Check if this scan spans multiple ports rapidly
            severity = "CRITICAL" if len(unique_ports) >= self.port_threshold * 2 else "HIGH"
            
            return {
                "category": "Port Scan",
                "severity": severity,
                "source_ip": src_ip,
                "destination_ip": dst_ip if len(targeted_hosts) == 1 else None,
                "description": f"Potential port scan detected from {src_ip}: {len(unique_ports)} unique ports targeted within {self.window_seconds}s.",
                "detection_rule": "RULE_PORT_SCAN_HORIZONTAL_VERTICAL",
                "evidence": {
                    "unique_ports_count": len(unique_ports),
                    "time_window_seconds": self.window_seconds,
                    "sample_ports": list(unique_ports)[:10],
                    "targeted_hosts_count": len(targeted_hosts),
                    "total_attempts": len(attempts)
                }
            }
        return None
