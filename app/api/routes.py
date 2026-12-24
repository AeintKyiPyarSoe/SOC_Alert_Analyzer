import uuid
import threading
import logging
from datetime import datetime, timezone
from typing import List, Optional
from pydantic import BaseModel
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query, Request, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_, func

from app.config import settings
from app.database.connection import get_db
from app.models.alert import Alert
from app.models.incident import Incident, IncidentAlert, demo_only_incident_filter, is_demo_only_incident
from app.schemas.alert import (
    AlertResponse, AlertStatusUpdate, DashboardStats
)
from app.schemas.incident import (
    IncidentResponse, IncidentDetailResponse, IncidentStatusUpdate
)
from app.parsers import get_parser, detect_source_type
from app.security.ingestion import AlertIngestor
from app.security.stats import dashboard_stats, visible_alerts
from app.security.correlator import IncidentCorrelator
from app.security.remediation import get_remediation_guidance
from app.security.mitre_mapper import MitreMapper
from app.security.auth import get_current_user, require_role, validate_token, Role, User
from app.security.session import session_manager
from app.security.upload_security import SecureUploadHandler
from app.security.stream import stream_manager

router = APIRouter()
logger = logging.getLogger(__name__)


class SecurityAuditTrail:
    """Thread-safe security audit trail for administrative operations."""
    def __init__(self, max_entries: int = 1000):
        self._entries: list = []
        self._lock = threading.Lock()
        self._max = max_entries

    def record(self, action: str, actor: str, role: str, client_ip: str, details: str = ""):
        with self._lock:
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "actor": actor,
                "role": role,
                "client_ip": client_ip,
                "details": details
            }
            self._entries.insert(0, entry)
            if len(self._entries) > self._max:
                self._entries.pop()

    def get_logs(self, limit: int = 100) -> list:
        with self._lock:
            return list(self._entries[:limit])

audit_trail = SecurityAuditTrail()


# -------------------------------------------------------------
# REST API: Authentication & Session Management
# -------------------------------------------------------------

class LoginRequest(BaseModel):
    api_key: str

@router.get("/auth/me")
def get_auth_profile(request: Request, user: User = Depends(get_current_user)):
    """Inspect caller's current authentication identity, role, environment mode, and CSRF token."""
    csrf_token = None
    session_token = request.cookies.get("soc_session")
    if session_token:
        session = session_manager.get_session(session_token)
        if session:
            csrf_token = session.csrf_token

    return {
        "authenticated": user.username not in ("anonymous", "demo_viewer"),
        "username": user.username,
        "role": user.role.value,
        "demo_mode": settings.DEMO_MODE,
        "auth_enabled": settings.AUTH_ENABLED,
        "csrf_token": csrf_token
    }

@router.post("/auth/login")
def login_route(payload: LoginRequest, request: Request, response: Response):
    """
    Authenticate browser session with an API key, issuing an HttpOnly opaque session cookie
    and CSRF token. The raw API key is never placed in cookies or sent back to JavaScript.
    Protected by IP rate limiting and security audit logging.
    """
    client_ip = request.client.host if request.client else "unknown"

    # 1. Rate Limiting Check
    is_locked, remaining = session_manager.is_rate_limited(client_ip)
    if is_locked:
        audit_trail.record("AUTH_LOCKED_OUT", "anonymous", "NONE", client_ip, f"Blocked: {remaining}s remaining")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Temporarily locked out. Please retry in {remaining} seconds."
        )

    user = validate_token(payload.api_key)
    if not user:
        session_manager.record_login_attempt(client_ip, success=False)
        audit_trail.record("AUTH_LOGIN_FAILED", "anonymous", "NONE", client_ip, "Invalid API key attempt")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key. Please check your credentials."
        )

    session_manager.record_login_attempt(client_ip, success=True)
    audit_trail.record("AUTH_LOGIN_SUCCESS", user.username, user.role.value, client_ip, "Session established")

    # Invalidate previous session token if rotating
    old_session = request.cookies.get("soc_session")
    if old_session:
        session_manager.revoke_session(old_session)

    session_token, csrf_token = session_manager.create_session(
        username=user.username,
        role=user.role.value,
        expiry_seconds=settings.SESSION_EXPIRY_SECONDS
    )

    # Set secure opaque session cookie
    response.set_cookie(
        key="soc_session",
        value=session_token,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.SESSION_EXPIRY_SECONDS,
        path="/"
    )
    # Set CSRF cookie readable by frontend JavaScript for double-submit header
    response.set_cookie(
        key="soc_csrf",
        value=csrf_token,
        httponly=False,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.SESSION_EXPIRY_SECONDS,
        path="/"
    )
    # Clear legacy plain API key cookie
    response.delete_cookie(key="soc_api_key", path="/")

    return {
        "status": "success",
        "username": user.username,
        "role": user.role.value,
        "csrf_token": csrf_token
    }

@router.post("/auth/logout")
def logout_route(request: Request, response: Response):
    """Revoke authenticated session on server and clear browser session cookies. Requires valid CSRF protection for active sessions."""
    session_token = request.cookies.get("soc_session")
    if session_token:
        session = session_manager.get_session(session_token.strip())
        if session:
            # Active browser session requires CSRF token verification
            client_csrf = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")
            if not session_manager.validate_csrf(session, client_csrf):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF validation failed: Invalid or missing CSRF token."
                )
            session_manager.revoke_session(session_token.strip())

    response.delete_cookie(key="soc_session", path="/")
    response.delete_cookie(key="soc_csrf", path="/")
    response.delete_cookie(key="soc_api_key", path="/")
    return {
        "status": "success",
        "message": "Logged out successfully."
    }

@router.post("/auth/ws-ticket")
def request_websocket_ticket(user: User = Depends(get_current_user)):
    """
    Generate a short-lived single-use connection ticket for secure WebSocket handshakes.
    Eliminates long-lived keys in WebSocket URL query strings.
    """
    if user.username in ("anonymous", "demo_viewer") and not settings.DEMO_MODE:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to request a WebSocket connection ticket."
        )
    ticket = session_manager.create_ws_ticket(user.username, user.role.value)
    return {"ticket": ticket}

# -------------------------------------------------------------
# REST API: Alerts
# -------------------------------------------------------------

@router.post("/alerts/upload", status_code=status.HTTP_201_CREATED)
async def upload_log_file(
    file: UploadFile = File(...),
    source_type: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """
    Ingest a security log file with strict size enforcement, content validation,
    normalization, explainable risk scoring, and incident correlation.
    Requires ANALYST or ADMIN role.
    """
    # Securely read and validate file (size limit, magic bytes, encoding, path traversal)
    safe_filename, content = await SecureUploadHandler.read_and_validate_file(file)

    # Determine or auto-detect parser
    if not source_type or source_type.lower() == "auto":
        detected_source = detect_source_type(content)
    else:
        detected_source = source_type

    try:
        parser = get_parser(detected_source)
        raw_events = parser.parse(content)
    except Exception as e:
        raise HTTPException(
            status_code=422,
            detail=f"Error parsing log file: {str(e)}"
        )

    if not raw_events:
        raise HTTPException(
            status_code=422,
            detail="No valid security alerts could be extracted from the uploaded file."
        )

    # Enforce maximum event count to prevent denial of service and memory exhaustion
    if len(raw_events) > settings.MAX_EVENTS_PER_UPLOAD:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded log file extracted {len(raw_events)} events, which exceeds the limit of {settings.MAX_EVENTS_PER_UPLOAD} events per upload."
        )

    # Normalize and persist alerts in bounded batches, then correlate in the same transaction
    try:
        ingestor = AlertIngestor(db)
        ingestor.add_all(raw_events)
        incidents = ingestor.correlate()
        total_ingested = ingestor.events_ingested

        # Commit entire atomic transaction (alerts + incidents)
        db.commit()

        # Broadcast structured summary notification over WebSocket to connected analysts
        try:
            import_summary = {
                "type": "IMPORT_SUMMARY",
                "origin": "HISTORICAL_LOG",
                "filename": safe_filename,
                "source_type": detected_source,
                "alerts_ingested": total_ingested,
                "incidents_created": len(incidents),
                "stats": dashboard_stats(db)
            }
            await stream_manager.broadcast(import_summary)
        except Exception as ws_err:
            logger.debug(f"Failed to broadcast import summary over WebSocket: {ws_err}")

    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        logger.error(f"Error during alert ingestion from '{safe_filename}': {exc}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Database transaction failure during alert ingestion: {str(exc)}"
        )

    duplicates = total_ingested - len(ingestor.created)
    recurrence_note = (
        f" {duplicates} repeated events were counted on existing alerts." if duplicates else ""
    )
    return {
        "status": "success",
        "message": f"Successfully ingested {total_ingested} alerts from '{safe_filename}'.{recurrence_note}",
        "source_type_used": detected_source,
        "alerts_count": total_ingested,
        "unique_alerts": len(ingestor.created),
        "incidents_created": len(incidents)
    }

@router.get("/alerts", response_model=List[AlertResponse])
def get_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity (LOW, MEDIUM, HIGH, CRITICAL)"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status; separate several with commas (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE)"),
    source_type: Optional[str] = Query(None, description="Filter by source tool (Wazuh, Suricata, Linux_Auth)"),
    origin: Optional[str] = Query(None, description="Filter by telemetry origin (HOST_TELEMETRY, HISTORICAL_LOG, SIMULATED_DEMO, SECURITY_DRILL)"),
    search: Optional[str] = Query(None, description="Search across IP, username, description"),
    sort: str = Query("newest", pattern="^(newest|priority)$", description="newest first, or highest risk score first"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """Retrieve normalized alerts with multi-attribute filtering and pagination."""
    # Guests only see simulated alerts. An explicit origin filter also finds alerts of a paused simulation
    is_guest = user.username in ("anonymous", "demo_viewer")
    query = db.query(Alert) if origin and not is_guest else visible_alerts(db, is_guest)

    if severity:
        query = query.filter(Alert.severity == severity.upper())
    if status_filter:
        query = query.filter(Alert.status.in_([v.strip() for v in status_filter.upper().split(",")]))
    if source_type:
        query = query.filter(Alert.source_type.ilike(f"%{source_type}%"))
    if origin:
        query = query.filter(Alert.telemetry_origin == origin.upper())
    if search:
        s = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Alert.source_ip.ilike(s),
                Alert.destination_ip.ilike(s),
                Alert.username.ilike(s),
                Alert.description.ilike(s),
                Alert.event_type.ilike(s)
            )
        )

    if sort == "priority":
        query = query.order_by(desc(Alert.risk_score))
    alerts = query.order_by(desc(Alert.timestamp)).offset(offset).limit(limit).all()
    return alerts

@router.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Retrieve single alert with full plain-language investigation guidance."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    if user.username in ("anonymous", "demo_viewer") and alert.telemetry_origin != "SIMULATED_DEMO":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to view genuine telemetry forensic details."
        )

    guidance = get_remediation_guidance(alert.event_type, alert.description)
    mitre_info = MitreMapper.get_details(alert.mitre_technique)

    alert_resp = AlertResponse.model_validate(alert)
    if user.username in ("anonymous", "demo_viewer"):
        alert_resp.raw_log = None

    return {
        "alert": alert_resp,
        "guidance": guidance,
        "mitre_details": mitre_info
    }

@router.patch("/alerts/{alert_id}/status", response_model=AlertResponse)
def update_alert_status(
    alert_id: uuid.UUID,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Transition alert through investigation lifecycle states. Requires ANALYST or ADMIN role."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    return alert

@router.delete("/alerts/{alert_id}", status_code=status.HTTP_200_OK)
def delete_alert(
    alert_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ADMIN))
):
    """Permanently delete an individual alert record. Requires ADMIN role."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    parent_incidents = list(alert.incidents)
    db.query(IncidentAlert).filter(IncidentAlert.alert_id == alert.id).delete()
    db.expire(alert, ["incidents"])
    db.delete(alert)
    db.flush()
    for incident in parent_incidents:
        db.expire(incident, ["alerts"])
        IncidentCorrelator.recalculate_after_removal(db, incident)
    db.commit()
    return {
        "status": "success",
        "message": f"Alert '{alert_id}' deleted successfully."
    }

# -------------------------------------------------------------
# REST API: Incidents
# -------------------------------------------------------------

@router.get("/incidents", response_model=List[IncidentResponse])
def get_incidents(
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """Retrieve correlated incidents list with pagination."""
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter.upper())
    # Protect sensitive genuine incidents from unauthenticated anonymous users
    if user.username in ("anonymous", "demo_viewer"):
        query = query.filter(*demo_only_incident_filter())
    incidents = query.order_by(desc(Incident.risk_score), desc(Incident.last_seen)).offset(offset).limit(limit).all()
    return incidents

@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """Retrieve incident details including member alerts and remediation checklist."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    if user.username in ("anonymous", "demo_viewer"):
        if not is_demo_only_incident(incident):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to view genuine incident telemetry."
            )

    guidance = get_remediation_guidance(incident.title, incident.description)
    mitre_info = MitreMapper.get_details(incident.mitre_technique)

    return {
        "incident": IncidentDetailResponse.model_validate(incident),
        "guidance": guidance,
        "mitre_details": mitre_info
    }

@router.patch("/incidents/{incident_id}/status", response_model=IncidentResponse)
def update_incident_status(
    incident_id: uuid.UUID,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Update status of an incident and cascade to linked alerts. Requires ANALYST or ADMIN role."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    incident.status = payload.status
    for alert in incident.alerts:
        alert.status = payload.status

    db.commit()
    db.refresh(incident)
    return incident

# -------------------------------------------------------------
# REST API: Dashboard Stats (SQL-Level Aggregation)
# -------------------------------------------------------------

@router.get("/dashboard/stats", response_model=DashboardStats)
def get_dashboard_stats(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """
    Calculate aggregated metrics using high-performance SQL group-by queries.
    Enforces user-aware authorization: anonymous/demo clients only receive statistics
    derived from SIMULATED_DEMO telemetry, preventing exposure of private operational metrics.
    """
    return DashboardStats(**dashboard_stats(db, is_guest=user.username in ("anonymous", "demo_viewer")))

# -------------------------------------------------------------
# REST API: Telemetry & Simulation Controls
# -------------------------------------------------------------

@router.post("/host/monitor/toggle")
async def toggle_host_monitor(
    active: bool = Query(...),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Enable or pause genuine host security monitoring. Requires ANALYST or ADMIN role."""
    if active:
        await stream_manager.start_host_monitoring()
    else:
        await stream_manager.stop_host_monitoring()
    status = stream_manager.get_status()
    return {
        "status": "success",
        **status
    }

@router.post("/simulation/toggle")
async def toggle_simulation(
    active: bool = Query(...),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Enable or pause synthetic demonstration threat simulation. Requires ANALYST or ADMIN role."""
    if active:
        await stream_manager.start_simulation()
    else:
        await stream_manager.stop_simulation()
    status = stream_manager.get_status()
    return {
        "status": "success",
        **status
    }

@router.post("/stream/toggle")
async def toggle_stream_backward_compat(
    active: bool = Query(...),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Backward-compatible toggle controlling synthetic threat simulation. Requires ANALYST or ADMIN role."""
    if active:
        await stream_manager.start_simulation()
    else:
        await stream_manager.stop_simulation()
    status = stream_manager.get_status()
    return {
        "status": "success",
        **status
    }

@router.get("/stream/status")
def get_stream_status():
    """Check authoritative lifecycle status of real-time host monitoring and simulation."""
    return stream_manager.get_status()

# -------------------------------------------------------------
# REST API: Real-World Host Sensor & Telemetry
# -------------------------------------------------------------

@router.get("/host/status")
def get_host_sensor_status(user: User = Depends(get_current_user)):
    """Retrieve live hardware, OS, network, and security posture of the current machine."""
    from app.security.stream import stream_manager
    if user.username in ("anonymous", "demo_viewer"):
        return {
            "hostname": "demo-soc-sensor-01",
            "platform": "Demo Security Environment",
            "os": "Demonstration Telemetry",
            "cpu_percent": 14.5,
            "memory_percent": 38.2,
            "process_count": 86,
            "interfaces": ["eth0 (demo)"],
            "listening_ports": [80, 443],
            "sanitized": True,
            "monitoring_active": stream_manager.host_monitoring_active,
            "auth_required_notice": "Authentication required for live genuine host telemetry."
        }
    from app.security.host_sensor import host_sensor
    return host_sensor.get_host_info()

@router.post("/host/audit")
def trigger_host_security_audit(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """
    Execute an immediate security audit of the local machine.
    Requires ANALYST or ADMIN role.
    """
    from app.security.host_sensor import host_sensor
    created = host_sensor.run_full_audit(db)
    incidents = host_sensor.affected_incidents(db, created)
    message = f"Host security audit complete. Found {len(created)} new findings."
    if host_sensor.security_log_accessible is False:
        message += " The Windows Security log was skipped: start the program as administrator to include failed logons."

    return {
        "status": "success",
        "message": message,
        "findings_count": len(created),
        "incidents_created": len(incidents),
        "host": host_sensor.get_host_info()
    }

@router.post("/host/drill")
async def trigger_host_test_drill(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """
    Generate an intentional, labeled [TEST DRILL] alert to evaluate triage playbooks.
    Requires ANALYST or ADMIN role. Broadcasts real drill alerts to connected authorized analysts.
    """
    from app.security.host_sensor import host_sensor
    res = host_sensor.run_test_drill(db)
    if res.get("status") == "success" and "alert" in res:
        payload = {
            "type": "LIVE_THREAT",
            "origin": res["alert"].get("telemetry_origin", "SECURITY_DRILL"),
            "alert": res["alert"],
            "stats": dashboard_stats(db)
        }
        await stream_manager.broadcast(payload)
    return res

@router.post("/alerts/clear")
def clear_all_alerts(
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ADMIN))
):
    """
    Clear all alerts and incidents. If host monitoring is active, re-scans the host for genuine live threats.
    If host monitoring is paused, purges all alerts without re-scanning or recreating baseline alerts.
    Requires elevated ADMIN role.
    """
    from app.security.host_sensor import host_sensor
    db.query(IncidentAlert).delete()
    db.query(Incident).delete()
    db.query(Alert).delete()
    db.commit()

    host_sensor.seen_signatures.clear()

    if stream_manager.host_monitoring_active:
        created = host_sensor.run_full_audit(db)
        incidents = host_sensor.affected_incidents(db, created)
        msg = f"All historical records cleared. Re-scanned host system: {len(created)} genuine findings."
        real_count = len(created)
        incidents_count = len(incidents)
    else:
        msg = "All historical records cleared. Host monitoring is paused; host was not re-scanned."
        real_count = 0
        incidents_count = 0

    audit_trail.record("ALERTS_CLEARED", user.username, user.role.value, "internal", msg)

    return {
        "status": "success",
        "message": msg,
        "real_alerts_count": real_count,
        "incidents_created": incidents_count
    }

@router.get("/audit/logs")
def get_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    user: User = Depends(require_role(Role.ADMIN))
):
    """
    Retrieve security audit trails.
    Requires elevated ADMIN role.
    """
    logs = audit_trail.get_logs(limit)
    return {
        "status": "success",
        "count": len(logs),
        "logs": logs
    }

@router.post("/sample-data/load/{dataset_type}")
def load_sample_dataset_route(
    dataset_type: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_role(Role.ANALYST))
):
    """Helper route to inject sample files directly for fast demonstration. Requires ANALYST role."""
    import sys
    from pathlib import Path
    from app.parsers.wazuh import WazuhParser
    from app.parsers.suricata import SuricataParser
    from app.parsers.linux_auth import LinuxAuthParser
    from app.parsers.windows_event import WindowsEventParser
    from app.parsers.generic_log import GenericLogParser

    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        sample_dirs = [
            Path(sys._MEIPASS) / "sample_alerts",
            Path(sys._MEIPASS) / "sample_data"
        ]
    else:
        root_dir = Path(__file__).resolve().parent.parent.parent
        sample_dirs = [
            root_dir / "sample_alerts",
            root_dir / "sample_data"
        ]

    def find_file(relative_subpath: Path) -> Optional[Path]:
        for d in sample_dirs:
            candidate = d / relative_subpath
            if candidate.exists():
                return candidate
        return None

    created = []
    dtype = dataset_type.strip().lower()

    if dtype == "wazuh":
        path = find_file(Path("wazuh_alerts.json")) or find_file(Path("wazuh") / "wazuh_alerts.json")
        if not path:
            raise HTTPException(status_code=404, detail="Wazuh sample file missing.")
        raw_events = WazuhParser().parse(path.read_text(encoding="utf-8"))
    elif dtype == "suricata":
        path = find_file(Path("suricata_eve.json")) or find_file(Path("suricata") / "suricata_eve.json")
        if not path:
            raise HTTPException(status_code=404, detail="Suricata sample file missing.")
        raw_events = SuricataParser().parse(path.read_text(encoding="utf-8"))
    elif dtype in ("linux", "linux_auth"):
        path = find_file(Path("linux") / "auth.log") or find_file(Path("auth.log"))
        if not path:
            raise HTTPException(status_code=404, detail="Linux auth sample file missing.")
        raw_events = LinuxAuthParser().parse(path.read_text(encoding="utf-8"))
    elif dtype in ("windows", "windows_events"):
        path = find_file(Path("windows_security_events.json"))
        if not path:
            raise HTTPException(status_code=404, detail="Windows sample file missing.")
        raw_events = WindowsEventParser().parse(path.read_text(encoding="utf-8"))
    elif dtype in ("web", "web_waf", "waf"):
        path = find_file(Path("web_application_alerts.json"))
        if not path:
            raise HTTPException(status_code=404, detail="Web WAF sample file missing.")
        raw_events = GenericLogParser().parse(path.read_text(encoding="utf-8"))
    elif dtype in ("multi_stage", "apt", "siem"):
        path = find_file(Path("siem_multi_stage_incident.json"))
        if not path:
            raise HTTPException(status_code=404, detail="Multi-stage SIEM sample file missing.")
        raw_events = GenericLogParser().parse(path.read_text(encoding="utf-8"))
    else:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid dataset type: {dataset_type}. Supported types: wazuh, suricata, linux_auth, windows, web, multi_stage"
        )

    # Same path as file uploads: loading a dataset twice updates recurrence counts
    ingestor = AlertIngestor(db)
    try:
        ingestor.add_all(raw_events)
        incidents = ingestor.correlate()
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "status": "success",
        "message": f"Successfully loaded {ingestor.events_ingested} sample {dtype} alerts.",
        "alerts_count": ingestor.events_ingested,
        "unique_alerts": len(ingestor.created),
        "incidents_created": len(incidents)
    }


@router.get("/reports/mitre")
def get_mitre_report(
    format: str = Query("json", pattern="^(json|markdown|text|md)$"),
    download: bool = Query(False),
    origin: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """
    Generate an automated MITRE ATT&CK Threat Summary Report mapping alerts
    to enterprise tactics, techniques, and matrix heatmaps.
    Supports JSON, Markdown, and ASCII text formats with optional file download.
    """
    import json as pyjson
    is_guest = user.username in ("anonymous", "demo_viewer")
    query = db.query(Alert)
    if is_guest:
        query = query.filter(Alert.telemetry_origin == "SIMULATED_DEMO")
    elif origin:
        query = query.filter(Alert.telemetry_origin == origin)

    alerts = query.order_by(desc(Alert.timestamp)).all()
    summary = MitreMapper.generate_summary_report(alerts)

    fmt = format.lower()
    if fmt in ("markdown", "md"):
        content = MitreMapper.generate_markdown_report(summary)
        headers = {}
        if download:
            headers["Content-Disposition"] = 'attachment; filename="mitre_attack_summary_report.md"'
        return Response(content=content, media_type="text/markdown", headers=headers)
    elif fmt == "text":
        content = MitreMapper.generate_text_summary(summary)
        headers = {}
        if download:
            headers["Content-Disposition"] = 'attachment; filename="mitre_attack_summary_report.txt"'
        return Response(content=content, media_type="text/plain", headers=headers)
    else:
        if download:
            return Response(
                content=pyjson.dumps(summary, indent=2),
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="mitre_attack_summary_report.json"'}
            )
        return summary


@router.get("/reports/mitre/matrix")
def get_mitre_matrix(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """
    Returns the MITRE ATT&CK Matrix Grid representation for visualization.
    """
    is_guest = user.username in ("anonymous", "demo_viewer")
    query = db.query(Alert)
    if is_guest:
        query = query.filter(Alert.telemetry_origin == "SIMULATED_DEMO")
    alerts = query.order_by(desc(Alert.timestamp)).all()
    summary = MitreMapper.generate_summary_report(alerts)
    return {
        "generated_at": summary["generated_at"],
        "coverage_percentage": summary["coverage_percentage"],
        "total_alerts": summary["total_alerts"],
        "mapped_alerts": summary["mapped_alerts"],
        "matrix_grid": summary["matrix_grid"],
        "top_techniques": summary["top_techniques"]
    }

