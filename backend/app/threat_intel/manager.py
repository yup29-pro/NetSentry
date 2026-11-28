import threading
from datetime import datetime
from typing import Dict, Any, Optional
from app.threat_intel.feodo import FeodoTrackerClient
from app.threat_intel.urlhaus import URLhausClient
from app.threat_intel.abuseipdb import AbuseIPDBClient

class ThreatIntelligenceManager:
    """
    Coordinates threat intelligence feeds, performs scheduled background syncs,
    and provides unified enrichment for alerts and IP investigations.
    """
    def __init__(self):
        self.feodo = FeodoTrackerClient()
        self.urlhaus = URLhausClient()
        self.abuseipdb = AbuseIPDBClient()
        self._sync_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def sync_all_feeds(self) -> Dict[str, Any]:
        """Synchronizes external feeds synchronously or on schedule."""
        feodo_count = self.feodo.sync_feed()
        urlhaus_count = self.urlhaus.sync_feed()
        return {
            "feodo_c2_indicators": feodo_count,
            "feodo_last_sync": self.feodo.last_sync.isoformat() if self.feodo.last_sync else None,
            "urlhaus_indicators": urlhaus_count,
            "urlhaus_last_sync": self.urlhaus.last_sync.isoformat() if self.urlhaus.last_sync else None,
            "abuseipdb_configured": bool(self.abuseipdb.api_key)
        }

    def enrich_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Enriches an IP with threat intelligence without declaring it malicious by default.
        """
        enrichment = {}
        feodo_match = self.feodo.lookup(ip)
        if feodo_match:
            enrichment["feodo_tracker"] = feodo_match

        urlhaus_match = self.urlhaus.lookup(ip)
        if urlhaus_match:
            enrichment["urlhaus"] = urlhaus_match

        abuse_match = self.abuseipdb.check_ip(ip)
        if abuse_match:
            enrichment["abuseipdb"] = abuse_match

        return enrichment if enrichment else None

    def start_background_scheduler(self, interval_hours: int = 6):
        if self._sync_thread and self._sync_thread.is_alive():
            return

        def worker():
            # Initial run
            self.sync_all_feeds()
            while not self._stop_event.is_set():
                self._stop_event.wait(interval_hours * 3600)
                if not self._stop_event.is_set():
                    self.sync_all_feeds()

        self._stop_event.clear()
        self._sync_thread = threading.Thread(target=worker, daemon=True)
        self._sync_thread.start()

    def stop_background_scheduler(self):
        self._stop_event.set()

threat_intel_manager = ThreatIntelligenceManager()
