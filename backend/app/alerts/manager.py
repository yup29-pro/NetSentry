from datetime import datetime
from typing import Dict, Any, Optional, List
import threading
import logging
from app.config import settings
from app.database import SessionLocal
from app.models.models import SecurityAlert
from app.threat_intel.manager import threat_intel_manager

logger = logging.getLogger("netsentry.alerts")

class AlertManager:
    """
    Unified Alert Manager handling alerts from:
    - Suricata signatures (EVE JSON)
    - Custom Python behavioral heuristics
    - Threat Intelligence matching
    Handles deduplication, threat intelligence enrichment, and DB persistence.
    """
    def __init__(self, dedup_window_seconds: int = None):
        self.dedup_window_seconds = dedup_window_seconds or settings.ALERT_DEDUP_WINDOW_SECONDS
        self._last_alert_times: Dict[tuple, datetime] = {}
        self._lock = threading.Lock()
        self.dispatch_subscribers: List[Any] = []

    def record_alert(self, alert_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        category = alert_data.get("category", "General Security Event")
        src_ip = alert_data.get("source_ip", "0.0.0.0")
        dst_ip = alert_data.get("destination_ip")
        rule = alert_data.get("detection_rule")
        source = alert_data.get("source", "BEHAVIORAL")
        now = alert_data.get("timestamp") or datetime.utcnow()

        dedup_key = (source, category, src_ip, rule)

        with self._lock:
            last_time = self._last_alert_times.get(dedup_key)
            if last_time and (now - last_time).total_seconds() < self.dedup_window_seconds:
                return None  # Suppressed by deduplication window
            self._last_alert_times[dedup_key] = now

        # Threat Intel Context Enrichment
        ti_context = alert_data.get("threat_intel_context")
        if not ti_context and src_ip:
            ti_context = threat_intel_manager.enrich_ip(src_ip)

        db = SessionLocal()
        try:
            alert_obj = SecurityAlert(
                timestamp=now,
                source=source,
                source_ip=src_ip,
                destination_ip=dst_ip,
                category=category,
                severity=alert_data.get("severity", "MEDIUM"),
                description=alert_data.get("description", ""),
                detection_rule=rule,
                evidence=alert_data.get("evidence", {}),
                threat_intel_context=ti_context,
                status="NEW"
            )
            db.add(alert_obj)
            db.commit()
            db.refresh(alert_obj)

            result = {
                "id": alert_obj.id,
                "timestamp": alert_obj.timestamp.isoformat(),
                "source": alert_obj.source,
                "source_ip": alert_obj.source_ip,
                "destination_ip": alert_obj.destination_ip,
                "category": alert_obj.category,
                "severity": alert_obj.severity,
                "description": alert_obj.description,
                "detection_rule": alert_obj.detection_rule,
                "evidence": alert_obj.evidence,
                "threat_intel_context": alert_obj.threat_intel_context,
                "status": alert_obj.status
            }

            # Broadcast to subscribers (WebSockets)
            for sub in list(self.dispatch_subscribers):
                try:
                    sub({"type": "alert", "alert": result})
                except Exception as e:
                    logger.error(f"Error broadcasting alert: {e}")

            return result
        except Exception as e:
            db.rollback()
            logger.error(f"Failed to record alert in DB: {e}")
            return None
        finally:
            db.close()

    def get_alerts(self, limit: int = 100, severity: str = None, category: str = None, status: str = None, source: str = None) -> List[SecurityAlert]:
        db = SessionLocal()
        try:
            query = db.query(SecurityAlert)
            if severity:
                query = query.filter(SecurityAlert.severity == severity.upper())
            if category:
                query = query.filter(SecurityAlert.category == category)
            if status:
                query = query.filter(SecurityAlert.status == status.upper())
            if source:
                query = query.filter(SecurityAlert.source == source.upper())
            return query.order_by(SecurityAlert.timestamp.desc()).limit(limit).all()
        finally:
            db.close()

    def update_status(self, alert_id: int, new_status: str) -> Optional[SecurityAlert]:
        db = SessionLocal()
        try:
            alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
            if alert:
                alert.status = new_status.upper()
                db.commit()
                db.refresh(alert)
                return alert
            return None
        finally:
            db.close()

alert_manager = AlertManager()
