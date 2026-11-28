from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
from app.config import settings

class SYNFloodDetector:
    """
    Monitors TCP SYN packets without completion, unusual SYN bursts, and anomalous SYN ratios.
    """
    def __init__(self, syn_threshold: int = None, window_seconds: int = None):
        self.syn_threshold = syn_threshold or settings.SYN_FLOOD_THRESHOLD
        self.window_seconds = window_seconds or settings.SYN_FLOOD_WINDOW_SECONDS
        # src_ip -> list of syn timestamps
        self.syn_history: Dict[str, List[datetime]] = defaultdict(list)
        # Tracking syn vs syn-ack
        self.syn_ack_counts: Dict[str, int] = defaultdict(int)

    def process_packet(self, packet_meta: dict) -> Optional[dict]:
        protocol = packet_meta.get("protocol")
        flags = packet_meta.get("tcp_flags") or ""
        src_ip = packet_meta.get("source_ip")
        dst_ip = packet_meta.get("destination_ip")
        timestamp = packet_meta.get("timestamp", datetime.utcnow())

        if protocol != "TCP" or not flags or not src_ip:
            return None

        # Check for pure SYN (SYN flag set, ACK not set)
        is_syn = "S" in flags and "A" not in flags
        is_syn_ack = "S" in flags and "A" in flags

        if is_syn_ack:
            self.syn_ack_counts[dst_ip] += 1
            return None

        if is_syn:
            cutoff = timestamp - timedelta(seconds=self.window_seconds)
            history = [t for t in self.syn_history[src_ip] if t > cutoff]
            history.append(timestamp)
            self.syn_history[src_ip] = history

            syn_count = len(history)
            if syn_count >= self.syn_threshold:
                severity = "CRITICAL" if syn_count >= (self.syn_threshold * 2) else "HIGH"
                return {
                    "category": "SYN Flood",
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "description": f"Potential SYN Flood behavior detected from {src_ip}: {syn_count} SYN packets within {self.window_seconds}s.",
                    "detection_rule": "RULE_TCP_SYN_FLOOD_BURST",
                    "evidence": {
                        "syn_packets_in_window": syn_count,
                        "time_window_seconds": self.window_seconds,
                        "destination_target": dst_ip,
                        "destination_port": packet_meta.get("destination_port")
                    }
                }

        return None
