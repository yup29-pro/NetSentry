from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
from app.config import settings

class DNSAnomalyDetector:
    """
    Analyzes DNS metadata for rapid query bursts, abnormally long domain names (DGA/DNS Tunneling),
    and suspicious query patterns.
    """
    def __init__(self, query_threshold: int = None, window_seconds: int = None, max_domain_len: int = None):
        self.query_threshold = query_threshold or settings.DNS_QUERY_BURST_THRESHOLD
        self.window_seconds = window_seconds or settings.DNS_WINDOW_SECONDS
        self.max_domain_len = max_domain_len or settings.DNS_LONG_DOMAIN_LENGTH
        # src_ip -> list of query timestamps
        self.dns_queries: Dict[str, List[datetime]] = defaultdict(list)

    def process_packet(self, packet_meta: dict) -> Optional[dict]:
        protocol = packet_meta.get("protocol")
        src_port = packet_meta.get("source_port")
        dst_port = packet_meta.get("destination_port")
        src_ip = packet_meta.get("source_ip")
        dst_ip = packet_meta.get("destination_ip")
        dns_query = packet_meta.get("dns_query")
        timestamp = packet_meta.get("timestamp", datetime.utcnow())

        # Check if DNS packet (port 53 or contains dns_query metadata)
        is_dns = (src_port == 53 or dst_port == 53 or dns_query is not None)
        if not is_dns or not src_ip:
            return None

        # 1. Excessively long domain name (Indicator of DNS Tunneling or DGA algorithm)
        if dns_query and len(dns_query) >= self.max_domain_len:
            return {
                "category": "DNS Anomaly",
                "severity": "HIGH",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "description": f"Excessively long DNS query length ({len(dns_query)} chars) targeting '{dns_query[:40]}...'. Potential DNS tunneling or DGA activity.",
                "detection_rule": "RULE_DNS_TUNNELING_LONG_DOMAIN",
                "evidence": {
                    "domain_length": len(dns_query),
                    "domain": dns_query,
                    "threshold_length": self.max_domain_len
                }
            }

        # 2. DNS query rate burst
        if dst_port == 53:  # Client initiating DNS requests
            cutoff = timestamp - timedelta(seconds=self.window_seconds)
            queries = [t for t in self.dns_queries[src_ip] if t > cutoff]
            queries.append(timestamp)
            self.dns_queries[src_ip] = queries

            if len(queries) >= self.query_threshold:
                return {
                    "category": "DNS Anomaly",
                    "severity": "MEDIUM",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "description": f"High DNS query burst: {len(queries)} DNS requests in {self.window_seconds}s from host {src_ip}.",
                    "detection_rule": "RULE_DNS_QUERY_FREQUENCY_BURST",
                    "evidence": {
                        "queries_in_window": len(queries),
                        "window_seconds": self.window_seconds,
                        "target_dns_server": dst_ip
                    }
                }

        return None
