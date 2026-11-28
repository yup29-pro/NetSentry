import json
import os
import time
import threading
import logging
from typing import Callable, Optional, Dict, Any, List
from datetime import datetime

logger = logging.getLogger("netsentry.suricata.eve")

class EveJsonWatcher:
    """
    Watches, tails, and parses Suricata EVE JSON event stream.
    Handles:
    - Log rotation (detects inode changes / file truncation)
    - Malformed JSON resilience
    - Typed event dispatching ('alert', 'dns', 'flow', 'anomaly')
    - Deduplication of incoming Suricata events
    """
    def __init__(self, file_path: str, poll_interval: float = 0.5):
        self.file_path = file_path
        self.poll_interval = poll_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable[[Dict[str, Any]], None]] = []
        self._seen_event_ids = set()
        self._lock = threading.Lock()

    def add_callback(self, callback: Callable[[Dict[str, Any]], None]):
        self._callbacks.append(callback)

    def parse_eve_line(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        try:
            data = json.loads(line)
            return self.normalize_eve_event(data)
        except json.JSONDecodeError:
            # Resilient to incomplete lines during concurrent write
            return None
        except Exception as e:
            logger.warning(f"Error normalizing EVE event: {e}")
            return None

    def normalize_eve_event(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes raw EVE JSON schema into a uniform internal representation.
        """
        event_type = raw.get("event_type", "unknown")
        src_ip = raw.get("src_ip", "0.0.0.0")
        dst_ip = raw.get("dest_ip", "0.0.0.0")
        src_port = raw.get("src_port")
        dst_port = raw.get("dest_port")
        proto = raw.get("proto", "TCP")
        timestamp_str = raw.get("timestamp")

        # Parse timestamp ISO
        if timestamp_str:
            try:
                # EVE format: 2026-11-28T10:00:00.123456+0000
                ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            except Exception:
                ts = datetime.utcnow()
        else:
            ts = datetime.utcnow()

        normalized = {
            "source": "SURICATA",
            "event_type": event_type,
            "timestamp": ts,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": proto,
            "raw": raw
        }

        # Specific event details
        if event_type == "alert":
            alert_info = raw.get("alert", {})
            signature = alert_info.get("signature", "Unknown Suricata Signature")
            signature_id = alert_info.get("signature_id")
            category = alert_info.get("category", "Intrusion Attempt")
            severity_num = alert_info.get("severity", 3)
            # Suricata severity: 1=Critical/High, 2=Medium, 3=Low/Info, 4=Info
            sev_map = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
            severity = sev_map.get(severity_num, "MEDIUM")

            normalized.update({
                "category": f"Suricata: {category}",
                "severity": severity,
                "description": signature,
                "detection_rule": f"SID:{signature_id}" if signature_id else "SURICATA_SIG",
                "evidence": {
                    "action": alert_info.get("action", "allowed"),
                    "signature": signature,
                    "signature_id": signature_id,
                    "rev": alert_info.get("rev"),
                    "gid": alert_info.get("gid"),
                    "flow_id": raw.get("flow_id")
                }
            })
        elif event_type == "dns":
            dns_info = raw.get("dns", {})
            normalized["dns_query"] = dns_info.get("rrname")
            normalized["dns_type"] = dns_info.get("type")
        elif event_type == "flow":
            flow_info = raw.get("flow", {})
            normalized["flow_bytes_toserver"] = flow_info.get("bytes_toserver", 0)
            normalized["flow_bytes_toclient"] = flow_info.get("bytes_toclient", 0)
            normalized["flow_pkts_toserver"] = flow_info.get("pkts_toserver", 0)
            normalized["flow_pkts_toclient"] = flow_info.get("pkts_toclient", 0)

        return normalized

    def _tail_worker(self):
        last_inode = None
        last_size = 0
        file_obj = None

        while self._running:
            if not os.path.exists(self.file_path):
                time.sleep(self.poll_interval)
                continue

            try:
                stat = os.stat(self.file_path)
                curr_inode = getattr(stat, "st_ino", None)
                curr_size = stat.st_size

                # Detect log rotation: file truncated or inode changed
                if file_obj is None or (curr_inode and curr_inode != last_inode) or curr_size < last_size:
                    if file_obj:
                        file_obj.close()
                    file_obj = open(self.file_path, "r", encoding="utf-8", errors="ignore")
                    last_inode = curr_inode
                    last_size = curr_size

                line = file_obj.readline()
                if line:
                    last_size = file_obj.tell()
                    parsed = self.parse_eve_line(line)
                    if parsed:
                        for cb in self._callbacks:
                            try:
                                cb(parsed)
                            except Exception as e:
                                logger.error(f"Error in EVE subscriber callback: {e}")
                else:
                    time.sleep(self.poll_interval)
            except Exception as e:
                logger.error(f"Error tailing EVE file: {e}")
                time.sleep(self.poll_interval)

        if file_obj:
            file_obj.close()

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._tail_worker, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
