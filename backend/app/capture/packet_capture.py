import threading
import time
from datetime import datetime
from typing import Optional, Dict, Any, List, Callable
from collections import deque
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR
from app.detection.utils import classify_direction, get_system_local_ips
from app.detection.engine import DetectionEngine
from app.database import SessionLocal
from app.models.models import NetworkPacket, NetworkFlow

class PacketCaptureEngine:
    """
    Live packet capture engine using Scapy.
    Extracts transport and network layer metadata without storing full packet payloads.
    Feeds extracted metadata to DetectionEngine and maintains live stats & flow state.
    """
    def __init__(self, detection_engine: Optional[DetectionEngine] = None):
        self.detection_engine = detection_engine or DetectionEngine()
        self.is_capturing = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.active_interface: Optional[str] = None
        
        # Local IP cache for direction classification
        self.local_ips = get_system_local_ips()
        
        # In-memory recent packets buffer for fast API retrieval & WebSocket streaming
        self.packet_buffer = deque(maxlen=1000)
        
        # Real-time traffic stats counters
        self.total_packets_captured = 0
        self.total_bytes_captured = 0
        self.incoming_packets_count = 0
        self.outgoing_packets_count = 0
        self.protocol_counts: Dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0}
        
        # Flow tracker in-memory cache: (src, dst, proto, dst_port) -> flow dict
        self.active_flows: Dict[tuple, Dict[str, Any]] = {}
        self._flow_lock = threading.Lock()
        
        # Callbacks for WebSocket broadcasting
        self.subscribers: List[Callable[[Dict[str, Any]], None]] = []

    def register_subscriber(self, callback: Callable[[Dict[str, Any]], None]):
        self.subscribers.append(callback)

    def unregister_subscriber(self, callback: Callable[[Dict[str, Any]], None]):
        if callback in self.subscribers:
            self.subscribers.remove(callback)

    def extract_metadata(self, packet) -> Optional[Dict[str, Any]]:
        """Parses Scapy packet and extracts necessary metadata without payload."""
        if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
            return None

        now = datetime.utcnow()
        pkt_len = len(packet)
        proto_str = "OTHER"
        src_port = None
        dst_port = None
        tcp_flags = None
        dns_query = None

        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        else:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        if packet.haslayer(TCP):
            proto_str = "TCP"
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
            tcp_flags = str(packet[TCP].flags)
        elif packet.haslayer(UDP):
            proto_str = "UDP"
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)
            if packet.haslayer(DNS):
                proto_str = "DNS"
                if packet.haslayer(DNSQR) and packet[DNSQR].qname:
                    try:
                        dns_query = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                    except Exception:
                        pass
        elif packet.haslayer(ICMP):
            proto_str = "ICMP"

        direction = classify_direction(src_ip, dst_ip, self.local_ips)

        return {
            "timestamp": now,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": proto_str,
            "packet_size": pkt_len,
            "tcp_flags": tcp_flags,
            "direction": direction,
            "dns_query": dns_query
        }

    def process_packet(self, packet):
        meta = self.extract_metadata(packet)
        if not meta:
            return

        # Update stats
        self.total_packets_captured += 1
        self.total_bytes_captured += meta["packet_size"]
        if meta["direction"] == "INBOUND":
            self.incoming_packets_count += 1
        else:
            self.outgoing_packets_count += 1

        proto_key = meta["protocol"] if meta["protocol"] in self.protocol_counts else "OTHER"
        self.protocol_counts[proto_key] = self.protocol_counts.get(proto_key, 0) + 1

        # Store in rolling buffer
        self.packet_buffer.append(meta)

        # Update Flow
        self._update_flow(meta)

        # Trigger Detection Engine
        alerts = self.detection_engine.analyze_packet(meta)

        # Notify subscribers (WebSockets)
        event_payload = {
            "type": "packet",
            "packet": {
                **meta,
                "timestamp": meta["timestamp"].isoformat()
            },
            "alerts": alerts
        }
        for sub in list(self.subscribers):
            try:
                sub(event_payload)
            except Exception:
                pass

    def _update_flow(self, meta: Dict[str, Any]):
        flow_key = (
            meta["source_ip"],
            meta["destination_ip"],
            meta["protocol"],
            meta["destination_port"]
        )
        now = meta["timestamp"]
        with self._flow_lock:
            if flow_key in self.active_flows:
                flow = self.active_flows[flow_key]
                flow["last_seen"] = now
                flow["packet_count"] += 1
                flow["total_bytes"] += meta["packet_size"]
            else:
                self.active_flows[flow_key] = {
                    "source_ip": meta["source_ip"],
                    "destination_ip": meta["destination_ip"],
                    "source_port": meta["source_port"],
                    "destination_port": meta["destination_port"],
                    "protocol": meta["protocol"],
                    "first_seen": now,
                    "last_seen": now,
                    "packet_count": 1,
                    "total_bytes": meta["packet_size"],
                    "connection_status": "ACTIVE"
                }

    def start_capture(self, interface: Optional[str] = None):
        if self.is_capturing:
            return True, "Capture already running"

        self.active_interface = interface
        self._stop_event.clear()
        self.is_capturing = True

        def capture_worker():
            try:
                # Scapy sniff
                sniff_kwargs = {
                    "prn": self.process_packet,
                    "store": False,
                    "stop_filter": lambda x: self._stop_event.is_set()
                }
                if self.active_interface:
                    sniff_kwargs["iface"] = self.active_interface

                sniff(**sniff_kwargs)
            except Exception as e:
                self.is_capturing = False

        self._thread = threading.Thread(target=capture_worker, daemon=True)
        self._thread.start()
        return True, f"Capture started on interface: {interface or 'Default'}"

    def stop_capture(self):
        if not self.is_capturing:
            return True, "Capture not running"

        self._stop_event.set()
        self.is_capturing = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        return True, "Capture stopped"

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_capturing": self.is_capturing,
            "active_interface": self.active_interface,
            "total_packets": self.total_packets_captured,
            "total_bytes": self.total_bytes_captured,
            "incoming_packets": self.incoming_packets_count,
            "outgoing_packets": self.outgoing_packets_count,
            "active_flows_count": len(self.active_flows)
        }

# Global singleton engine instance
capture_engine = PacketCaptureEngine()
