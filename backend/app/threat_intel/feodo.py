import time
import threading
import httpx
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List
import logging

logger = logging.getLogger("netsentry.threat_intel")

class FeodoTrackerClient:
    """
    Abuse.ch Feodo Tracker client.
    Pulls botnet C2 IP addresses.
    Free, publicly available, updated regularly.
    """
    FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"

    def __init__(self, cache_ttl_seconds: int = 21600):  # 6 hours TTL
        self.cache_ttl = cache_ttl_seconds
        self.last_sync: Optional[datetime] = None
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def sync_feed(self) -> int:
        try:
            with httpx.Client(timeout=10.0) as client:
                res = client.get(self.FEED_URL)
                if res.status_code == 200:
                    data = res.json()
                    new_cache = {}
                    for item in data:
                        ip = item.get("ip_address")
                        if ip:
                            new_cache[ip] = {
                                "source": "Feodo Tracker (abuse.ch)",
                                "malware": item.get("malware", "Botnet C2"),
                                "first_seen": item.get("first_seen"),
                                "confidence": 90,  # High confidence from abuse.ch
                                "status": item.get("status", "active")
                            }
                    with self._lock:
                        self._cache = new_cache
                        self.last_sync = datetime.utcnow()
                    logger.info(f"Feodo Tracker synced {len(new_cache)} C2 indicators.")
                    return len(new_cache)
        except Exception as e:
            logger.warning(f"Failed to sync Feodo Tracker feed: {e}")
        return len(self._cache)

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._cache.get(ip)
