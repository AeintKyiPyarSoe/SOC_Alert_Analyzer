from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    String, Integer, Text, DateTime, ForeignKey, CheckConstraint, Index, Uuid
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.connection import Base

if TYPE_CHECKING:
    from app.models.alert import Alert


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    __table_args__ = (
        Index("idx_incident_alerts_alert_id", "alert_id"),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    correlation_key: Mapped[Optional[str]] = mapped_column(
        String(128), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)
    
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    alert_count: Mapped[int] = mapped_column(Integer, default=1)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    # Relationship to member Alerts
    alerts: Mapped[List[Alert]] = relationship(
        secondary="incident_alerts", back_populates="incidents"
    )

    __table_args__ = (
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="chk_incident_risk_score"),
        CheckConstraint("alert_count >= 1", name="chk_incident_alert_count"),
        Index("idx_incidents_status_last_seen", "status", "last_seen"),
        Index("idx_incidents_risk_last_seen", "risk_score", "last_seen"),
        Index("idx_incidents_correlation_status", "correlation_key", "status"),
    )


def demo_only_incident_filter() -> tuple:
    """
    Conditions selecting incidents that unauthenticated visitors may see: at least one member
    alert, and every member alert is simulated. An incident without alerts is not proven to be
    demonstration data and stays hidden.
    """
    from app.models.alert import Alert
    return (
        Incident.alerts.any(Alert.telemetry_origin == "SIMULATED_DEMO"),
        ~Incident.alerts.any(Alert.telemetry_origin != "SIMULATED_DEMO"),
    )


def is_demo_only_incident(incident: Incident) -> bool:
    """Python counterpart of demo_only_incident_filter() for a loaded incident."""
    return bool(incident.alerts) and all(a.telemetry_origin == "SIMULATED_DEMO" for a in incident.alerts)
