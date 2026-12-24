import uuid
from datetime import datetime
from typing import Any, Dict, Optional
from pydantic import BaseModel, ConfigDict, Field

class AlertBase(BaseModel):
    timestamp: datetime
    is_valid_timestamp: bool = True
    source_type: str
    telemetry_origin: str = "HISTORICAL_LOG"
    event_type: str
    description: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    username: Optional[str] = None
    severity: str = "MEDIUM"
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_factors: Optional[Dict[str, Any]] = None
    mitre_technique: Optional[str] = None
    status: str = "OPEN"
    raw_log: Optional[str] = None
    occurrence_count: int = 1
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

class AlertCreate(AlertBase):
    pass

class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")

class AlertResponse(AlertBase):
    id: uuid.UUID
    created_at: datetime
    score_explanation: str = ""

    model_config = ConfigDict(from_attributes=True)

class DashboardStats(BaseModel):
    total_alerts: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    open_count: int
    investigating_count: int
    resolved_count: int
    false_positive_count: int
    total_incidents: int
