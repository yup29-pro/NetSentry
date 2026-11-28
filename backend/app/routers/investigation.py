from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from datetime import datetime
from collections import defaultdict
from app.database import get_db
from app.models.models import SecurityAlert
from app.capture.packet_capture import capture_engine
from app.detection.utils import is_ip_private, is_ip_local, get_system_local_ips
from app.config import settings

router = APIRouter(prefix="/api/investigation", tags=["IP Investigation"])

@router.get("/ip/{ip}")
def investigate_ip(ip: str, db: Session = Depends(get_db)):
    if not ip or len(ip.strip()) < 3:
        raise HTTPException(status_code=400, detail="Invalid IP address provided")

    ip = ip.strip()
    local_ips = get_system_local_ips()
    
    # Check IP properties
    private_status = is_ip_private(ip)
    local_status = is_ip_local(ip, local_ips)
    blocklisted_status = ip in settings.IP_BLOCKLIST

    # Query associated alerts
    alerts = db.query(SecurityAlert).filter(
        (SecurityAlert.source_ip == ip) | (SecurityAlert.destination_ip == ip)
    ).order_by(SecurityAlert.timestamp.desc()).limit(50).all()

    alert_list = []
    for a in alerts:
        alert_list.append({
            "id": a.id,
            "timestamp": a.timestamp.isoformat(),
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "category": a.category,
            "severity": a.severity,
            "description": a.description,
            "detection_rule": a.detection_rule,
            "evidence": a.evidence,
            "status": a.status
        })

    # Flow and protocol analysis from active engine memory
    total_connections = 0
    total_bytes = 0
    protocol_counts = defaultdict(int)
    associated_flows = []
    first_seen = None
    last_seen = None

    with capture_engine._flow_lock:
        for flow_key, flow in capture_engine.active_flows.items():
            if flow["source_ip"] == ip or flow["destination_ip"] == ip:
                total_connections += flow["packet_count"]
                total_bytes += flow["total_bytes"]
                protocol_counts[flow["protocol"]] += flow["packet_count"]
                
                f_seen = flow["first_seen"]
                l_seen = flow["last_seen"]
                if not first_seen or f_seen < first_seen:
                    first_seen = f_seen
                if not last_seen or l_seen > last_seen:
                    last_seen = l_seen

                item = dict(flow)
                if isinstance(item["first_seen"], datetime):
                    item["first_seen"] = item["first_seen"].isoformat()
                if isinstance(item["last_seen"], datetime):
                    item["last_seen"] = item["last_seen"].isoformat()
                associated_flows.append(item)

    return {
        "ip": ip,
        "is_private": private_status,
        "is_local": local_status,
        "is_blocklisted": blocklisted_status,
        "total_connections": total_connections,
        "total_bytes": total_bytes,
        "first_seen": first_seen.isoformat() if first_seen else None,
        "last_seen": last_seen.isoformat() if last_seen else None,
        "protocol_usage": dict(protocol_counts),
        "alerts_associated": alert_list,
        "recent_flows": associated_flows[:25]
    }
