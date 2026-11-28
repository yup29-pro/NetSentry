from fastapi import APIRouter, Query
from typing import List, Optional
from datetime import datetime
from app.capture.packet_capture import capture_engine

router = APIRouter(prefix="/api", tags=["Packets & Flows"])

@router.get("/packets")
def get_packets(
    limit: int = Query(50, ge=1, le=500),
    protocol: Optional[str] = None,
    ip: Optional[str] = None,
    direction: Optional[str] = None
):
    """Retrieves recent captured packets from memory ring buffer with filters."""
    packets = list(capture_engine.packet_buffer)
    # Reverse to show newest first
    packets.reverse()

    filtered = []
    for pkt in packets:
        if protocol and pkt.get("protocol", "").upper() != protocol.upper():
            continue
        if ip and (pkt.get("source_ip") != ip and pkt.get("destination_ip") != ip):
            continue
        if direction and pkt.get("direction", "").upper() != direction.upper():
            continue
            
        pkt_copy = dict(pkt)
        if isinstance(pkt_copy.get("timestamp"), datetime):
            pkt_copy["timestamp"] = pkt_copy["timestamp"].isoformat()
        filtered.append(pkt_copy)
        if len(filtered) >= limit:
            break

    return filtered

@router.get("/flows")
def get_flows(limit: int = Query(50, ge=1, le=200)):
    """Retrieves active network flows tracked by the engine."""
    with capture_engine._flow_lock:
        flows = list(capture_engine.active_flows.values())

    flows.sort(key=lambda f: f.get("last_seen"), reverse=True)
    results = []
    for f in flows[:limit]:
        item = dict(f)
        if isinstance(item.get("first_seen"), datetime):
            item["first_seen"] = item["first_seen"].isoformat()
        if isinstance(item.get("last_seen"), datetime):
            item["last_seen"] = item["last_seen"].isoformat()
        results.append(item)
    return results
