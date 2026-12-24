import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from sqlalchemy import case, func, insert, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.models.alert import Alert
from app.models.incident import Incident, IncidentAlert
from app.security.ip_utils import IPClassifier
from app.security.risk_engine import RiskEngine


def _to_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _chunks(values: List[Any], size: int = 500) -> Iterator[List[Any]]:
    """Databases limit the number of parameters in one statement."""
    for start in range(0, len(values), size):
        yield values[start:start + size]


class IncidentCorrelator:
    """
    Correlates individual security alerts into consolidated incident cases.

    Key capabilities:
      1. Efficient SQL-level filtering: processes only unlinked alerts instead of loading the entire DB.
      2. Cross-upload incident merging: merges new alerts into existing open incidents if matching
         entity signature and within the sliding correlation window.
      3. Deduplication: prevents redundant incident creation and avoids duplicate junction links.
      4. Accurate IP context: properly classifies public vs private network origins.
      5. Out-of-order timestamp resiliency: chronologically sorts alerts before time-window clustering.
      6. Burst awareness: a deduplicated alert counts once per occurrence, so 30 identical failed
         logins escalate exactly like 30 separate alerts.
      7. Origin isolation: demo and drill alerts never share an incident with genuine telemetry.
    """

    AUTH_FAILURES = frozenset({"ssh_authentication_failure", "ssh_invalid_user", "windows_failed_logon"})
    AUTH_SUCCESSES = frozenset({"ssh_login_successful", "windows_successful_logon"})

    # Sensors that poll a state: seeing the same open port again is not another attack attempt
    STATE_SENSORS = ("Host_Network_Sensor", "Host_Security_Posture", "Host_Process_Sensor", "Host_Security_Sensor")

    ISOLATED_ORIGINS = {"SIMULATED_DEMO": "demo", "SECURITY_DRILL": "drill"}

    # ------------------------------------------------------------------
    # Entry points
    # ------------------------------------------------------------------

    @classmethod
    def correlate_alerts(cls, db: Session, window_seconds: Optional[int] = None, commit: bool = True) -> List[Incident]:
        """Links every unlinked alert to an incident. Returns the incidents created or extended."""
        if window_seconds is None:
            window_seconds = settings.CORRELATION_WINDOW_SECONDS
        window = timedelta(seconds=window_seconds)

        # Query ONLY alerts that are not yet linked to any incident
        filter_expr = [IncidentAlert.incident_id.is_(None)]
        if not settings.DEMO_MODE:
            filter_expr.append(Alert.telemetry_origin != "SIMULATED_DEMO")

        unlinked_alerts = (
            db.query(Alert)
            .outerjoin(IncidentAlert, Alert.id == IncidentAlert.alert_id)
            .filter(*filter_expr)
            .order_by(Alert.timestamp.asc())
            .all()
        )
        if not unlinked_alerts:
            return []

        grouped: Dict[str, List[Alert]] = {}
        for alert in unlinked_alerts:
            grouped.setdefault(cls._correlation_key(alert), []).append(alert)

        # Large imports create thousands of incidents: candidates are loaded once, totals are kept
        # in memory and rows are written in bulk instead of several statements per incident
        open_incidents, legacy_incidents = cls._load_open_incidents(db, list(grouped))
        totals: Dict[uuid.UUID, Dict[str, Any]] = {}
        links: List[Dict[str, uuid.UUID]] = []
        affected: Dict[uuid.UUID, Incident] = {}
        for key, group in grouped.items():
            candidates = open_incidents.setdefault(key, [])
            active: Optional[Incident] = None
            for cluster in cls._cluster_by_time(group, window):
                incident = active if active and cls._accepts(active, cluster, window) else None
                incident = incident or cls._match_open_incident(candidates, legacy_incidents, cluster, window)
                if incident is None:
                    incident = cls._create_incident(db, cluster, key)
                    candidates.append(incident)
                    totals[incident.id] = cls._empty_totals()
                elif incident.id not in totals:
                    totals[incident.id] = cls._member_totals(db, [incident.id])[incident.id]
                active = incident
                affected[incident.id] = incident
                links.extend({"incident_id": incident.id, "alert_id": a.id} for a in cluster)
                cls._add_to_totals(totals[incident.id], cluster)
                cls._assess(incident, cluster, window, totals[incident.id])

        db.flush()
        db.execute(insert(IncidentAlert), links)

        if commit:
            db.commit()
        else:
            db.flush()
        return list(affected.values())

    @classmethod
    def refresh_recurring_alerts(cls, db: Session, alerts: Iterable[Alert]) -> None:
        """
        Re-assesses open incidents whose linked alerts recurred after they were correlated,
        so that a burst split over several uploads or scans still escalates.
        """
        window = timedelta(seconds=settings.CORRELATION_WINDOW_SECONDS)
        by_id = {alert.id: alert for alert in alerts}
        if not by_id:
            return
        db.flush()
        # Two key lookups: a join makes SQLite scan every open incident for each alert
        members: Dict[uuid.UUID, List[Alert]] = {}
        for ids in _chunks(list(by_id)):
            links = db.query(IncidentAlert.incident_id, IncidentAlert.alert_id).filter(IncidentAlert.alert_id.in_(ids))
            for incident_id, alert_id in links:
                members.setdefault(incident_id, []).append(by_id[alert_id])
        incidents = {
            incident.id: incident
            for ids in _chunks(list(members))
            for incident in db.query(Incident).filter(Incident.id.in_(ids))
            if incident.status in ("OPEN", "INVESTIGATING")
        }
        totals = cls._member_totals(db, list(incidents))
        for incident_id, incident in incidents.items():
            cls._assess(incident, members[incident_id], window, totals[incident_id])
        db.flush()

    @classmethod
    def recalculate_after_removal(cls, db: Session, incident: Incident) -> None:
        """Updates an incident after member alerts were deleted; removes it when none are left."""
        count, first_seen, last_seen, max_risk = (
            db.query(
                func.count(Alert.id),
                func.min(func.coalesce(Alert.first_seen, Alert.timestamp)),
                func.max(func.coalesce(Alert.last_seen, Alert.timestamp)),
                func.max(Alert.risk_score)
            )
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .filter(IncidentAlert.incident_id == incident.id)
            .one()
        )
        if not count:
            db.delete(incident)
            db.flush()
            return
        incident.alert_count = count
        incident.first_seen = first_seen
        incident.last_seen = last_seen
        incident.risk_score = max_risk
        incident.title = ""
        incident.mitre_technique = None
        remaining = (
            db.query(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .filter(IncidentAlert.incident_id == incident.id)
            .all()
        )
        window = timedelta(seconds=settings.CORRELATION_WINDOW_SECONDS)
        cls._assess(incident, remaining, window, cls._member_totals(db, [incident.id])[incident.id])
        db.flush()

    # ------------------------------------------------------------------
    # Grouping
    # ------------------------------------------------------------------

    @classmethod
    def _correlation_key(cls, alert: Alert) -> str:
        """Entity key. Failures and successes of the same source belong to one auth sequence."""
        entity_ip = alert.source_ip or alert.destination_ip or "internal_host"
        is_auth = alert.event_type in cls.AUTH_FAILURES or alert.event_type in cls.AUTH_SUCCESSES
        key = f"{entity_ip}:{'auth_sequence' if is_auth else alert.event_type}"
        isolated = cls.ISOLATED_ORIGINS.get(alert.telemetry_origin)
        return f"{key}:{isolated}" if isolated else key

    @staticmethod
    def _start(alert: Alert) -> datetime:
        return _to_utc(alert.first_seen or alert.timestamp) or datetime.min.replace(tzinfo=timezone.utc)

    @staticmethod
    def _end(alert: Alert) -> datetime:
        return _to_utc(alert.last_seen or alert.timestamp) or datetime.min.replace(tzinfo=timezone.utc)

    @classmethod
    def _cluster_by_time(cls, alerts: List[Alert], max_gap: timedelta) -> List[List[Alert]]:
        """Splits alerts into runs whose activity periods are at most max_gap apart."""
        clusters: List[List[Alert]] = []
        cluster_end = None
        # Chronologically sort alerts before clustering to handle out-of-order ingestion
        for alert in sorted(alerts, key=cls._start):
            if cluster_end is not None and cls._start(alert) - cluster_end <= max_gap:
                clusters[-1].append(alert)
                cluster_end = max(cluster_end, cls._end(alert))
            else:
                clusters.append([alert])
                cluster_end = cls._end(alert)
        return clusters

    @classmethod
    def _bounds(cls, cluster: List[Alert]):
        """
        Activity period of a cluster. Only alerts with a real event time define it;
        otherwise the ingestion time is used.
        """
        valid = [a for a in cluster if a.is_valid_timestamp is not False and a.timestamp is not None]
        if valid:
            return min(cls._start(a) for a in valid), max(cls._end(a) for a in valid)
        created = [_to_utc(a.created_at or a.timestamp) for a in cluster]
        return min(created), max(created)

    @classmethod
    def _accepts(cls, incident: Incident, cluster: List[Alert], window: timedelta) -> bool:
        start, end = cls._bounds(cluster)
        return (
            incident.status == "OPEN"
            and incident.alert_count < settings.MAX_ALERTS_PER_INCIDENT
            and _to_utc(incident.last_seen) >= start - window
            and _to_utc(incident.first_seen) <= end + window
        )

    @staticmethod
    def _load_open_incidents(db: Session, keys: List[str]) -> Tuple[Dict[str, List[Incident]], List[Incident]]:
        """Open incidents by correlation key, and those stored before correlation keys were introduced."""
        by_key: Dict[str, List[Incident]] = {}
        for chunk in _chunks(keys):
            for incident in db.query(Incident).filter(Incident.status == "OPEN", Incident.correlation_key.in_(chunk)):
                by_key.setdefault(incident.correlation_key, []).append(incident)
        legacy = db.query(Incident).filter(Incident.status == "OPEN", Incident.correlation_key.is_(None)).all()
        return by_key, legacy

    @classmethod
    def _match_open_incident(
        cls, candidates: List[Incident], legacy: List[Incident], cluster: List[Alert], window: timedelta
    ) -> Optional[Incident]:
        """The most recently active open incident of this entity whose timeframe is adjacent (within the window)."""
        src_label = cls._source_label(cluster[0])
        title_prefix = f"{cls._readable(cluster[0].event_type)} Incident".lower()
        matches = [i for i in candidates if cls._accepts(i, cluster, window)]
        matches += [
            i for i in legacy
            if i.title.lower().startswith(title_prefix)
            and (src_label in i.title or src_label in i.description)
            and cls._accepts(i, cluster, window)
        ]
        return max(matches, key=lambda i: _to_utc(i.last_seen), default=None)

    # ------------------------------------------------------------------
    # Incident construction and assessment
    # ------------------------------------------------------------------

    @staticmethod
    def _readable(event_type: str) -> str:
        acronyms = {"ssh", "sql", "xss", "dns", "ntlm", "waf"}
        return " ".join(w.upper() if w in acronyms else w.capitalize() for w in event_type.split("_") if w)

    @classmethod
    def _title(cls, lead: Alert, failures_per_window: int) -> str:
        if lead.event_type in cls.AUTH_FAILURES and failures_per_window >= 10:
            service = "Windows Logon" if lead.event_type.startswith("windows") else "SSH"
            return f"{service} Brute Force Incident from {cls._source_label(lead)}"
        return f"{cls._readable(lead.event_type)} Incident from {cls._source_label(lead)}"

    @staticmethod
    def _source_label(alert: Alert) -> str:
        ip = alert.source_ip or alert.destination_ip
        return ip if ip and ip not in ("0.0.0.0", "::", "127.0.0.1", "::1") else "Local Host"  # nosec B104

    @classmethod
    def _create_incident(cls, db: Session, cluster: List[Alert], correlation_key: str) -> Incident:
        first_seen, last_seen = cls._bounds(cluster)
        incident = Incident(
            id=uuid.uuid4(),
            correlation_key=correlation_key,
            title="",
            description="",
            risk_score=0,
            status="OPEN",
            first_seen=first_seen,
            last_seen=last_seen,
            alert_count=len(cluster)
        )
        db.add(incident)
        return incident

    @staticmethod
    def _empty_totals() -> Dict[str, Any]:
        return {"alerts": 0, "events": 0, "max_risk": 0, "failures": 0, "first_failure": None, "last_success": None}

    @classmethod
    def _add_to_totals(cls, totals: Dict[str, Any], cluster: List[Alert]) -> None:
        """Adds alerts to the totals. Must count exactly like _member_totals()."""
        for alert in cluster:
            occurrences = alert.occurrence_count or 1
            totals["alerts"] += 1
            totals["events"] += 1 if alert.source_type in cls.STATE_SENSORS else occurrences
            totals["max_risk"] = max(totals["max_risk"], alert.risk_score or 0)
            if alert.event_type in cls.AUTH_FAILURES:
                totals["failures"] += occurrences
                first = _to_utc(totals["first_failure"])
                totals["first_failure"] = min(first, cls._start(alert)) if first else cls._start(alert)
            elif alert.event_type in cls.AUTH_SUCCESSES:
                last = _to_utc(totals["last_success"])
                totals["last_success"] = max(last, cls._end(alert)) if last else cls._end(alert)

    @classmethod
    def _member_totals(cls, db: Session, incident_ids: List[uuid.UUID]) -> Dict[uuid.UUID, Dict[str, Any]]:
        """Aggregates the stored member alerts of incidents."""
        db.flush()
        occurrences = func.coalesce(Alert.occurrence_count, 1)
        start = func.coalesce(Alert.first_seen, Alert.timestamp)
        end = func.coalesce(Alert.last_seen, Alert.timestamp)
        failure = Alert.event_type.in_(cls.AUTH_FAILURES)
        success = Alert.event_type.in_(cls.AUTH_SUCCESSES)
        totals = {incident_id: cls._empty_totals() for incident_id in incident_ids}
        for ids in _chunks(incident_ids):
            rows = (
                db.query(
                    IncidentAlert.incident_id,
                    func.count(Alert.id),
                    func.sum(case((Alert.source_type.in_(cls.STATE_SENSORS), 1), else_=occurrences)),
                    func.max(Alert.risk_score),
                    func.sum(case((failure, occurrences), else_=0)),
                    func.min(case((failure, start))),
                    func.max(case((success, end))),
                )
                .join(Alert, IncidentAlert.alert_id == Alert.id)
                .filter(IncidentAlert.incident_id.in_(ids))
                .group_by(IncidentAlert.incident_id)
                .all()
            )
            for row in rows:
                totals[row[0]] = {
                    "alerts": int(row[1] or 0),
                    "events": int(row[2] or 0),
                    "max_risk": int(row[3] or 0),
                    "failures": int(row[4] or 0),
                    "first_failure": row[5],
                    "last_success": row[6],
                }
        return totals

    @staticmethod
    def _burst_size(events: int, first_seen: datetime, last_seen: datetime, window: timedelta) -> int:
        """
        Events per correlation window. Activity spread over a longer period is averaged,
        so routine recurrences over a whole day do not look like a rapid burst.
        """
        duration = (_to_utc(last_seen) - _to_utc(first_seen)).total_seconds()
        span = window.total_seconds()
        if duration <= span or span <= 0:
            return max(1, events)
        return max(1, round(events * span / duration))

    @classmethod
    def _assess(
        cls, incident: Incident, cluster: List[Alert], window: timedelta, totals: Dict[str, Any]
    ) -> None:
        """Updates counts, period, risk and narrative after alerts were added or recurred."""
        if any(a.is_valid_timestamp is not False for a in cluster):
            start, end = cls._bounds(cluster)
            incident.first_seen = min(_to_utc(incident.first_seen), start)
            incident.last_seen = max(_to_utc(incident.last_seen), end)

        incident.alert_count = max(1, totals["alerts"])
        burst = cls._burst_size(totals["events"], incident.first_seen, incident.last_seen, window)

        # The most severe event type describes the cluster
        lead = max(cluster, key=lambda a: (RiskEngine.BASE_SEVERITY_MAP.get(a.event_type, 30), a.risk_score or 0))
        compound_risk, severity, factors = RiskEngine.calculate_risk(
            event_type=lead.event_type,
            source_type=lead.source_type,
            frequency_count=burst,
            is_external_ip=IPClassifier.is_public_ip(lead.source_ip),
            is_known_attack_signature=burst > 10
        )
        factors["correlated_events"] = burst

        for alert in cluster:
            if compound_risk > (alert.risk_score or 0):
                alert.risk_score = compound_risk
                alert.severity = severity
                alert.risk_factors = factors

        previous_risk = incident.risk_score or 0
        incident.risk_score = max(previous_risk, totals["max_risk"], compound_risk)

        source = cls._source_label(lead)
        period = (
            f"between {incident.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')} and "
            f"{incident.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}"
        )

        if cls._is_compromise(totals):
            incident.risk_score = max(incident.risk_score, 85)
            incident.title = f"Compromised Account: Brute Force Success Incident from {source}"
            incident.description = (
                f"CRITICAL MULTI-STAGE ATTACK: Repeated authentication failures followed by successful login "
                f"from {source} ({totals['events']} correlated events {period})."
            )
        else:
            title = cls._title(lead, burst)
            if not incident.title or ("Brute Force" in title and "Brute Force" not in incident.title):
                incident.title = title
            incident.description = (
                f"Detected {totals['events']} correlated '{lead.event_type}' events "
                f"originating from {source} {period}."
            )
        if not incident.mitre_technique or incident.risk_score > previous_risk:
            incident.mitre_technique = lead.mitre_technique or incident.mitre_technique

    @staticmethod
    def _is_compromise(totals: Dict[str, Any]) -> bool:
        """Repeated failures and a later success. One mistyped password is not an attack."""
        first_failure, last_success = totals["first_failure"], totals["last_success"]
        if totals["failures"] < settings.BRUTE_FORCE_MIN_FAILURES or not first_failure or not last_success:
            return False
        return _to_utc(last_success) >= _to_utc(first_failure)
