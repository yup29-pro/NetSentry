import os
import threading
import httpx
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger("netsentry.threat_intel")

class AbuseIPDBClient:
    """
    AbuseIPDB client with local caching and rate-limit backoff handling.
    Enriches IP investigations with community abuse confidence scores.
    """
    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._cache_expiry: Dict[str, datetime] = {}
        self._lock = threading.Lock()
        self.is_rate_limited = False
        self.rate_limit_reset: Optional[datetime] = None

    def check_ip(self, ip: str, max_age_in_days: int = 90) -> Optional[Dict[str, Any]]:
        # Return cached result if fresh (< 24 hours)
        with self._lock:
            if ip in self._cache:
                if datetime.utcnow() < self._cache_expiry.get(ip, datetime.utcnow()):
                    return self._cache[ip]

        if not self.api_key:
            return None

        # Check rate-limit cooldown
        if self.is_rate_limited and self.rate_limit_reset:
            if datetime.utcnow() < self.rate_limit_reset:
                return None
            else:
                self.is_rate_limited = False

        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }
        params = {
            "ipAddress": ip,
            "maxAgeInDays": max_age_in_days,
            "verbose": ""
        }

        try:
            with httpx.Client(timeout=5.0) as client:
                res = client.get(self.API_URL, headers=headers, params=params)
                if res.status_code == 200:
                    data = res.json().get("data", {})
                    confidence = data.get("abuseConfidenceScore", 0)
                    result = {
                        "source": "AbuseIPDB",
                        "confidence": confidence,
                        "total_reports": data.get("totalReports", 0),
                        "country_code": data.get("countryCode"),
                        "isp": data.get("isp"),
                        "domain": data.get("domain"),
                        "last_reported_at": data.get("lastReportedAt"),
                        "is_whitelisted": data.get("isWhitelisted", False)
                    }
                    with self._lock:
                        self._cache[ip] = result
                        self._cache_expiry[ip] = datetime.utcnow() + timedelta(hours=24)
                    return result
                elif res.status_code == 429:
                    self.is_rate_limited = True
                    self.rate_limit_reset = datetime.utcnow() + timedelta(minutes=15)
                    logger.warning("AbuseIPDB rate limit reached. Backing off 15m.")
        except Exception as e:
            logger.warning(f"Error querying AbuseIPDB for {ip}: {e}")

        return None
