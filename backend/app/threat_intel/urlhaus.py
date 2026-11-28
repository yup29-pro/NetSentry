import threading
import httpx
from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger("netsentry.threat_intel")

class URLhausClient:
    """
    Abuse.ch URLhaus client.
    Pulls active malware URLs, payload drop hosts, and C2 hostnames.
    """
    FEED_URL = "https://urlhaus.abuse.ch/downloads/json_recent/"

    def __init__(self, cache_ttl_seconds: int = 21600):
        self.cache_ttl = cache_ttl_seconds
        self.last_sync: Optional[datetime] = None
        self._domain_cache: Dict[str, Dict[str, Any]] = {}
        self._ip_cache: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def sync_feed(self) -> int:
        try:
            with httpx.Client(timeout=10.0) as client:
                res = client.get(self.FEED_URL)
                if res.status_code == 200:
                    data = res.json()
                    new_domains = {}
                    for item in data:
                        # Extract host/domain
                        url = item.get("url", "")
                        threat = item.get("threat", "Malware")
                        reporter = item.get("reporter")
                        host = url.split("://")[-1].split("/")[0].split(":")[0] if "://" in url else None
                        if host:
                            entry = {
                                "source": "URLhaus (abuse.ch)",
                                "threat": threat,
                                "url": url,
                                "reporter": reporter,
                                "confidence": 85
                            }
                            new_domains[host.lower()] = entry

                    with self._lock:
                        self._domain_cache = new_domains
                        self.last_sync = datetime.utcnow()
                    logger.info(f"URLhaus synced {len(new_domains)} malicious hosts.")
                    return len(new_domains)
        except Exception as e:
            logger.warning(f"Failed to sync URLhaus feed: {e}")
        return len(self._domain_cache)

    def lookup(self, host_or_ip: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._domain_cache.get(host_or_ip.lower())
