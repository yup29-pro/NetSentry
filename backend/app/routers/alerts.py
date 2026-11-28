from fastapi import APIRouter, HTTPException, Query, Depends
from typing import List, Optional
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.models import SecurityAlert
from app.schemas.schemas import AlertStatusUpdate
from app.alerts.manager import alert_manager

router = APIRouter(prefix="/api", tags=["Security Alerts"])

@router.get("/alerts")
def get_alerts(
    limit: int = Query(100, ge=1, le=500),
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(SecurityAlert)
    if severity:
        query = query.filter(SecurityAlert.severity == severity.upper())
    if category:
        query = query.filter(SecurityAlert.category == category)
    if status:
        query = query.filter(SecurityAlert.status == status.upper())
    if source:
        query = query.filter(SecurityAlert.source == source.upper())

    alerts = query.order_by(SecurityAlert.timestamp.desc()).limit(limit).all()
    results = []
    for a in alerts:
        results.append({
            "id": a.id,
            "timestamp": a.timestamp.isoformat(),
            "source": a.source,
            "source_ip": a.source_ip,
            "destination_ip": a.destination_ip,
            "category": a.category,
            "severity": a.severity,
            "description": a.description,
            "detection_rule": a.detection_rule,
            "evidence": a.evidence,
            "threat_intel_context": a.threat_intel_context,
            "status": a.status
        })
    return results

@router.get("/alerts/{alert_id}")
def get_alert_by_id(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "id": alert.id,
        "timestamp": alert.timestamp.isoformat(),
        "source": alert.source,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "category": alert.category,
        "severity": alert.severity,
        "description": alert.description,
        "detection_rule": alert.detection_rule,
        "evidence": alert.evidence,
        "threat_intel_context": alert.threat_intel_context,
        "status": alert.status
    }

@router.patch("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, update: AlertStatusUpdate, db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    valid_statuses = ["NEW", "ACKNOWLEDGED", "RESOLVED"]
    if update.status.upper() not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {valid_statuses}")

    alert.status = update.status.upper()
    db.commit()
    db.refresh(alert)
    return {
        "id": alert.id,
        "status": alert.status,
        "message": f"Alert {alert_id} status updated to {alert.status}"
    }
