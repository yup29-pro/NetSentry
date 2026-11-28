from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.database import get_db
from app.models.models import SecurityAlert
from app.capture.packet_capture import capture_engine
from app.schemas.schemas import SystemOverviewStats

router = APIRouter(prefix="/api/statistics", tags=["Statistics"])

@router.get("/overview", response_model=SystemOverviewStats)
def get_overview_statistics(db: Session = Depends(get_db)):
    status = capture_engine.get_status()
    total_alerts = db.query(SecurityAlert).count()
    critical_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == "CRITICAL").count()
    high_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == "HIGH").count()

    return SystemOverviewStats(
        total_packets=status["total_packets"],
        incoming_packets=status["incoming_packets"],
        outgoing_packets=status["outgoing_packets"],
        active_flows=status["active_flows_count"],
        total_alerts=total_alerts,
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        capture_status="RUNNING" if status["is_capturing"] else "STOPPED",
        active_interface=status["active_interface"],
        packets_per_second=round(min(len(capture_engine.packet_buffer), 150) / 5.0, 1) if status["is_capturing"] else 0.0,
        bytes_per_second=round(status["total_bytes"] / 60.0, 1) if status["is_capturing"] else 0.0
    )

@router.get("/protocols")
def get_protocol_distribution():
    total = sum(capture_engine.protocol_counts.values()) or 1
    results = []
    for proto, count in capture_engine.protocol_counts.items():
        results.append({
            "protocol": proto,
            "count": count,
            "percentage": round((count / total) * 100, 1)
        })
    return results

@router.get("/traffic")
def get_traffic_history():
    """Generates 12 historical time slots based on buffered traffic."""
    now = datetime.utcnow()
    points = []
    # Create 12 points spanning the last 2 minutes
    packets = list(capture_engine.packet_buffer)
    for i in range(11, -1, -1):
        t_slot = now - timedelta(seconds=i * 10)
        time_label = t_slot.strftime("%H:%M:%S")
        # Estimate slice from buffer
        slice_pkts = [p for p in packets if abs((now - p.get("timestamp", now)).total_seconds() - i*10) < 10]
        in_bytes = sum(p.get("packet_size", 0) for p in slice_pkts if p.get("direction") == "INBOUND")
        out_bytes = sum(p.get("packet_size", 0) for p in slice_pkts if p.get("direction") != "INBOUND")
        
        points.append({
            "timestamp": time_label,
            "incoming_bytes": in_bytes,
            "outgoing_bytes": out_bytes,
            "packet_count": len(slice_pkts)
        })
    return points
