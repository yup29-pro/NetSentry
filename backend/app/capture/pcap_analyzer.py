import os
from datetime import datetime
from typing import Dict, Any, List
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR
from app.detection.engine import DetectionEngine
from app.detection.utils import classify_direction, get_system_local_ips

class PCAPAnalyzer:
    """
    Offline PCAP / PCAPNG packet analysis engine.
    Extracts metadata from captured files, generates network flows,
    and runs the full threat detection engine.
    """
    def __init__(self, detection_engine: DetectionEngine = None):
        self.detection_engine = detection_engine or DetectionEngine()
        self.local_ips = get_system_local_ips()

    def analyze_pcap_file(self, file_path: str) -> Dict[str, Any]:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        # Validate file size (e.g. limit to 50MB for in-memory safety)
        file_size = os.path.getsize(file_path)
        if file_size > 50 * 1024 * 1024:
            raise ValueError("File exceeds maximum supported size (50MB).")

        packets = rdpcap(file_path)
        total_packets = len(packets)
        
        extracted_packets = []
        alerts_generated = []
        flows_dict = {}
        protocol_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "DNS": 0, "OTHER": 0}
        total_bytes = 0
        unique_ips = set()

        for pkt in packets:
            if not (pkt.haslayer(IP) or pkt.haslayer(IPv6)):
                continue

            # Timestamp from packet if available, else now
            pkt_time = datetime.fromtimestamp(float(pkt.time)) if hasattr(pkt, 'time') else datetime.utcnow()
            pkt_len = len(pkt)
            total_bytes += pkt_len
            
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
            else:
                src_ip = pkt[IPv6].src
                dst_ip = pkt[IPv6].dst

            unique_ips.add(src_ip)
            unique_ips.add(dst_ip)

            proto_str = "OTHER"
            src_port = None
            dst_port = None
            tcp_flags = None
            dns_query = None

            if pkt.haslayer(TCP):
                proto_str = "TCP"
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
                tcp_flags = str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                proto_str = "UDP"
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)
                if pkt.haslayer(DNS):
                    proto_str = "DNS"
                    if pkt.haslayer(DNSQR) and pkt[DNSQR].qname:
                        try:
                            dns_query = pkt[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        except Exception:
                            pass
            elif pkt.haslayer(ICMP):
                proto_str = "ICMP"

            protocol_stats[proto_str if proto_str in protocol_stats else "OTHER"] += 1
            direction = classify_direction(src_ip, dst_ip, self.local_ips)

            meta = {
                "timestamp": pkt_time,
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

            if len(extracted_packets) < 500:
                extracted_packets.append({
                    **meta,
                    "timestamp": pkt_time.isoformat()
                })

            # Update flow
            flow_key = (src_ip, dst_ip, proto_str, dst_port)
            if flow_key in flows_dict:
                flows_dict[flow_key]["packet_count"] += 1
                flows_dict[flow_key]["total_bytes"] += pkt_len
                flows_dict[flow_key]["last_seen"] = pkt_time.isoformat()
            else:
                flows_dict[flow_key] = {
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": src_port,
                    "destination_port": dst_port,
                    "protocol": proto_str,
                    "first_seen": pkt_time.isoformat(),
                    "last_seen": pkt_time.isoformat(),
                    "packet_count": 1,
                    "total_bytes": pkt_len,
                    "connection_status": "COMPLETED"
                }

            # Run detection rules
            alerts = self.detection_engine.analyze_packet(meta)
            for a in alerts:
                alerts_generated.append(a)

        return {
            "summary": {
                "file_name": os.path.basename(file_path),
                "total_packets_analyzed": total_packets,
                "total_bytes": total_bytes,
                "unique_ips_count": len(unique_ips),
                "flows_count": len(flows_dict),
                "alerts_detected": len(alerts_generated),
                "protocols": protocol_stats
            },
            "alerts": alerts_generated,
            "flows": list(flows_dict.values())[:100],
            "packets_sample": extracted_packets
        }
