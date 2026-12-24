from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from sqlalchemy import (
    JSON, String, Integer, Boolean, Text, DateTime, CheckConstraint, Index, Uuid
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.connection import Base

if TYPE_CHECKING:
    from app.models.incident import Incident


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    is_valid_timestamp: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    telemetry_origin: Mapped[str] = mapped_column(
        String(32), default="HISTORICAL_LOG", nullable=False, index=True
    )  # e.g. 'HOST_TELEMETRY', 'HISTORICAL_LOG', 'SIMULATED_DEMO', 'SECURITY_DRILL'
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM", index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    # Breakdown returned by RiskEngine.calculate_risk (NULL for alerts stored before v1.2.17)
    risk_factors: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON(none_as_null=True), nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)
    raw_log: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    # Relationship to Incidents via junction table
    incidents: Mapped[List[Incident]] = relationship(
        secondary="incident_alerts", back_populates="alerts"
    )

    __table_args__ = (
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="chk_alert_risk_score"),
        Index("idx_alerts_correlation", "source_ip", "destination_ip", "event_type", "timestamp"),
        Index("idx_alerts_status_timestamp", "status", "timestamp"),
        Index("idx_alerts_severity_timestamp", "severity", "timestamp"),
        Index("idx_alerts_origin_timestamp", "telemetry_origin", "timestamp"),
        Index("idx_alerts_dedup", "event_type", "source_type", "source_ip", "status", "last_seen"),
    )

    @property
    def score_explanation(self) -> str:
        """Readable breakdown of the risk score."""
        from app.security.risk_engine import RiskEngine
        return RiskEngine.explain(self.risk_score, self.risk_factors)
