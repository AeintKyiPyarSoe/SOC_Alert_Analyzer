"""
app/security/stats.py
Single definition of which alerts and incidents a dashboard visitor sees, and of the KPI
numbers derived from them. Used by the web page, the REST API and the live stream so that
all three always show the same totals.
"""

from typing import Any, Dict

from sqlalchemy import func
from sqlalchemy.orm import Query, Session

from app.config import settings
from app.models.alert import Alert
from app.models.incident import Incident, demo_only_incident_filter

DEMO_ORIGIN = "SIMULATED_DEMO"


def _include_demo() -> bool:
    from app.security.stream import stream_manager
    return settings.DEMO_MODE or stream_manager.simulation_active


def visible_alerts(db: Session, is_guest: bool = False) -> Query:
    """Guests only see simulated alerts; production views leave leftover simulated alerts out."""
    query = db.query(Alert)
    if is_guest:
        return query.filter(Alert.telemetry_origin == DEMO_ORIGIN)
    if not _include_demo():
        return query.filter(Alert.telemetry_origin != DEMO_ORIGIN)
    return query


def visible_incidents(db: Session, is_guest: bool = False) -> Query:
    query = db.query(Incident)
    if is_guest:
        return query.filter(*demo_only_incident_filter())
    if not _include_demo():
        return query.filter(Incident.alerts.any(Alert.telemetry_origin != DEMO_ORIGIN))
    return query


def dashboard_stats(db: Session, is_guest: bool = False) -> Dict[str, Any]:
    alerts = visible_alerts(db, is_guest)
    severity = dict(alerts.with_entities(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all())
    status = dict(alerts.with_entities(Alert.status, func.count(Alert.id)).group_by(Alert.status).all())
    total_incidents = visible_incidents(db, is_guest).with_entities(func.count(Incident.id)).scalar() or 0
    return {
        "total_alerts": sum(severity.values()),
        "critical_count": severity.get("CRITICAL", 0),
        "high_count": severity.get("HIGH", 0),
        "medium_count": severity.get("MEDIUM", 0),
        "low_count": severity.get("LOW", 0),
        "open_count": status.get("OPEN", 0),
        "investigating_count": status.get("INVESTIGATING", 0),
        "resolved_count": status.get("RESOLVED", 0),
        "false_positive_count": status.get("FALSE_POSITIVE", 0),
        "total_incidents": total_incidents,
    }
