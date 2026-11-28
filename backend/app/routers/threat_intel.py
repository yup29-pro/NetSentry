from fastapi import APIRouter
from typing import Dict, Any
from app.threat_intel.manager import threat_intel_manager
from app.suricata.detector import SuricataDetector

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence & Suricata"])

@router.get("/status")
def get_threat_intel_status() -> Dict[str, Any]:
    return {
        "feodo_tracker": {
            "c2_count": len(threat_intel_manager.feodo._cache),
            "last_sync": threat_intel_manager.feodo.last_sync.isoformat() if threat_intel_manager.feodo.last_sync else None
        },
        "urlhaus": {
            "malicious_hosts_count": len(threat_intel_manager.urlhaus._domain_cache),
            "last_sync": threat_intel_manager.urlhaus.last_sync.isoformat() if threat_intel_manager.urlhaus.last_sync else None
        },
        "abuseipdb": {
            "configured": bool(threat_intel_manager.abuseipdb.api_key),
            "cached_ips": len(threat_intel_manager.abuseipdb._cache)
        }
    }

@router.post("/sync")
def trigger_threat_intel_sync() -> Dict[str, Any]:
    return threat_intel_manager.sync_all_feeds()

@router.get("/suricata/status")
def get_suricata_engine_status() -> Dict[str, Any]:
    return SuricataDetector.get_suricata_status()
