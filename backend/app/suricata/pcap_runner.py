import os
import tempfile
import subprocess
from typing import Dict, Any, List, Optional
from app.suricata.detector import SuricataDetector
from app.suricata.eve_watcher import EveJsonWatcher

class SuricataPcapRunner:
    """
    Executes Suricata against an offline PCAP file (-r <pcap> -l <temp_dir>)
    and extracts the generated eve.json events.
    """
    @staticmethod
    def run_pcap_analysis(pcap_path: str, suricata_bin: Optional[str] = None) -> Dict[str, Any]:
        binary = suricata_bin or SuricataDetector.find_suricata_binary()
        if not binary:
            return {
                "success": False,
                "error": "Suricata binary not installed on this host. Please install Suricata or use standard PCAP analysis.",
                "alerts": [],
                "events_count": 0
            }

        if not os.path.isfile(pcap_path):
            return {
                "success": False,
                "error": f"PCAP file not found: {pcap_path}",
                "alerts": [],
                "events_count": 0
            }

        temp_log_dir = tempfile.mkdtemp(prefix="netsentry_suricata_")
        try:
            cmd = [
                binary,
                "-r", pcap_path,
                "-l", temp_log_dir,
                "-k", "none"  # ignore checksums on captured pcaps
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            eve_file = os.path.join(temp_log_dir, "eve.json")
            if not os.path.exists(eve_file):
                return {
                    "success": True,
                    "message": "Suricata completed inspection (0 events logged in eve.json).",
                    "alerts": [],
                    "events_count": 0,
                    "stdout": res.stdout[:500]
                }

            watcher = EveJsonWatcher(eve_file)
            alerts = []
            all_events = []
            with open(eve_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    ev = watcher.parse_eve_line(line)
                    if ev:
                        all_events.append(ev)
                        if ev.get("event_type") == "alert":
                            alerts.append(ev)

            return {
                "success": True,
                "alerts": alerts,
                "total_events": len(all_events),
                "eve_file": eve_file
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Suricata processing timed out (> 60s).", "alerts": []}
        except Exception as e:
            return {"success": False, "error": str(e), "alerts": []}
