from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
from app.config import settings

class TrafficAnomalyDetector:
    """
    Monitors traffic volume, sudden packet frequency spikes, and unexpected protocol bursts.
    """
    def __init__(self, pps_threshold: int = None, window_seconds: int = None):
        self.pps_threshold = pps_threshold or settings.TRAFFIC_SPIKE_PPS_THRESHOLD
        self.window_seconds = window_seconds or settings.TRAFFIC_WINDOW_SECONDS
        self.packet_timestamps: List[datetime] = []
        self.ip_packet_counts: Dict[str, List[datetime]] = defaultdict(list)
        self.bytes_in_window = 0

    def process_packet(self, packet_meta: dict) -> Optional[dict]:
        timestamp = packet_meta.get("timestamp", datetime.utcnow())
        src_ip = packet_meta.get("source_ip")
        packet_size = packet_meta.get("packet_size", 0)

        # Global sliding window
        cutoff = timestamp - timedelta(seconds=self.window_seconds)
        self.packet_timestamps = [t for t in self.packet_timestamps if t > cutoff]
        self.packet_timestamps.append(timestamp)

        total_in_window = len(self.packet_timestamps)
        current_pps = total_in_window / max(1, self.window_seconds)

        # Global spike
        if current_pps >= self.pps_threshold:
            return {
                "category": "Traffic Anomaly",
                "severity": "HIGH",
                "source_ip": src_ip or "0.0.0.0",
                "destination_ip": packet_meta.get("destination_ip"),
                "description": f"Abnormal overall traffic spike: {int(current_pps)} packets/sec (threshold: {self.pps_threshold} pps).",
                "detection_rule": "RULE_TRAFFIC_VOLUME_SPIKE",
                "evidence": {
                    "current_pps": round(current_pps, 2),
                    "threshold_pps": self.pps_threshold,
                    "window_seconds": self.window_seconds,
                    "total_packets_in_window": total_in_window
                }
            }

        # Per IP spike
        if src_ip:
            ip_times = [t for t in self.ip_packet_counts[src_ip] if t > cutoff]
            ip_times.append(timestamp)
            self.ip_packet_counts[src_ip] = ip_times

            ip_pps = len(ip_times) / max(1, self.window_seconds)
            if ip_pps >= (self.pps_threshold * 0.6):  # single IP driving high PPS
                return {
                    "category": "Traffic Anomaly",
                    "severity": "HIGH",
                    "source_ip": src_ip,
                    "destination_ip": packet_meta.get("destination_ip"),
                    "description": f"Single host {src_ip} transmitting abnormally high traffic volume ({int(ip_pps)} pps).",
                    "detection_rule": "RULE_HOST_BANDWIDTH_ANOMALY",
                    "evidence": {
                        "host_pps": round(ip_pps, 2),
                        "packets_in_window": len(ip_times),
                        "window_seconds": self.window_seconds
                    }
                }

        return None
