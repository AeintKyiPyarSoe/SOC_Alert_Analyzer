"""
app/security/ingestion.py
Shared persistence path for every telemetry source (uploads, sample datasets, host sensor).

An event identical to an OPEN alert inside the deduplication window increments that alert's
recurrence counters instead of creating another row. The caller owns the transaction.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import and_, desc, func, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.models.alert import Alert
from app.models.incident import Incident
from app.security.correlator import IncidentCorrelator
from app.security.normalizer import AlertNormalizer


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


class AlertIngestor:
    """Normalizes, deduplicates and stages events for a single ingestion run."""

    IDENTITY_FIELDS = ("event_type", "description", "source_type", "source_ip", "destination_ip", "username")

    MAX_PRELOADED_ALERTS = 20000

    def __init__(self, db: Session, default_origin: str = "HISTORICAL_LOG"):
        self.db = db
        self.default_origin = default_origin
        self.window = timedelta(seconds=settings.DEDUP_WINDOW_SECONDS)
        self.created: List[Alert] = []
        self.recurred: Dict[uuid.UUID, Alert] = {}
        self.events_ingested = 0
        self._candidates: Dict[Tuple, List[Alert]] = {}
        self._touched: Set[uuid.UUID] = set()
        self._unflushed = 0
        self._stored: Optional[Dict[Tuple, List[Alert]]] = None

    def add(self, raw_event: Dict[str, Any]) -> Tuple[Alert, bool]:
        """Stages one parsed event. Returns (alert, is_new)."""
        return self._stage(raw_event, self._normalize(raw_event))

    def _normalize(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        raw_event.setdefault("telemetry_origin", self.default_origin)
        return AlertNormalizer.normalize(raw_event)

    def _stage(self, raw_event: Dict[str, Any], norm: Dict[str, Any]) -> Tuple[Alert, bool]:
        ts = _utc(norm["timestamp"])
        repeats = max(1, int(raw_event.get("repeat_count") or 1))
        self.events_ingested += repeats

        key = (norm["telemetry_origin"], *(norm[f] for f in self.IDENTITY_FIELDS))
        existing = self._match_in_run(key, ts)
        if existing is None:
            if self._stored is None:
                existing = self._match_in_database(norm, ts)
            else:
                existing = self._match(self._stored.get(key, []), ts)
        if existing is not None and raw_event.get("replayed_source") and existing.id not in self._touched:
            if _utc(existing.first_seen or existing.timestamp) <= ts <= _utc(existing.last_seen or existing.timestamp):
                # Stored before a restart: the source was read again, the event did not happen again
                return existing, False
        if existing is not None:
            self._touched.add(existing.id)
            existing.occurrence_count = (existing.occurrence_count or 1) + repeats
            existing.first_seen = min(_utc(existing.first_seen or existing.timestamp), ts)
            existing.last_seen = max(_utc(existing.last_seen or existing.timestamp), ts)
            if existing not in self._candidates.setdefault(key, []):
                self._candidates[key].append(existing)
                self.recurred[existing.id] = existing
            return existing, False

        alert = Alert(id=uuid.uuid4(), occurrence_count=repeats, first_seen=ts, last_seen=ts, **norm)
        self.db.add(alert)
        self._touched.add(alert.id)
        self.created.append(alert)
        self._candidates.setdefault(key, []).append(alert)

        # Flush in bounded batches to balance memory and I/O
        self._unflushed += 1
        if self._unflushed >= settings.DB_BATCH_SIZE:
            self.db.flush()
            self._unflushed = 0
        return alert, True

    def add_all(self, raw_events: Iterable[Dict[str, Any]]) -> None:
        events = [(raw, self._normalize(raw)) for raw in raw_events]
        if not events:
            return
        # One query for the whole period replaces one query per event
        times = [_utc(norm["timestamp"]) for _, norm in events]
        self._stored = self._load_stored_alerts(min(times) - self.window, max(times) + self.window)
        try:
            for raw, norm in events:
                self._stage(raw, norm)
        finally:
            self._stored = None

    def _load_stored_alerts(self, start: datetime, end: datetime) -> Optional[Dict[Tuple, List[Alert]]]:
        """
        Open alerts active in the period by identity, least recently active first. None when there
        are too many to keep in memory; each event is then looked up in the database.
        """
        alerts = (
            self.db.query(Alert)
            .filter(
                Alert.status == "OPEN",
                func.coalesce(Alert.last_seen, Alert.timestamp) >= start,
                func.coalesce(Alert.first_seen, Alert.timestamp) <= end
            )
            .order_by(func.coalesce(Alert.last_seen, Alert.timestamp))
            .limit(self.MAX_PRELOADED_ALERTS + 1)
            .all()
        )
        if len(alerts) > self.MAX_PRELOADED_ALERTS:
            return None
        stored: Dict[Tuple, List[Alert]] = {}
        for alert in alerts:
            key = (alert.telemetry_origin or "HISTORICAL_LOG", *(getattr(alert, f) for f in self.IDENTITY_FIELDS))
            stored.setdefault(key, []).append(alert)
        return stored

    def correlate(self) -> List[Incident]:
        """Flushes staged alerts and correlates them without committing."""
        self.db.flush()
        self._unflushed = 0
        incidents = IncidentCorrelator.correlate_alerts(self.db, commit=False) if self.created else []
        IncidentCorrelator.refresh_recurring_alerts(self.db, list(self.recurred.values()))
        return incidents

    def _match_in_run(self, key: Tuple, ts: datetime) -> Optional[Alert]:
        return self._match(self._candidates.get(key, []), ts)

    def _match(self, candidates: List[Alert], ts: datetime) -> Optional[Alert]:
        """The last candidate that was active within the deduplication window around ts."""
        for candidate in reversed(candidates):
            first = _utc(candidate.first_seen or candidate.timestamp)
            last = _utc(candidate.last_seen or candidate.timestamp)
            if last >= ts - self.window and first <= ts + self.window:
                return candidate
        return None

    def _match_in_database(self, norm: Dict[str, Any], ts: datetime) -> Optional[Alert]:
        origin = norm["telemetry_origin"]
        origin_filter = Alert.telemetry_origin == origin
        if origin == "HISTORICAL_LOG":
            origin_filter = or_(origin_filter, Alert.telemetry_origin.is_(None))
        window_start, window_end = ts - self.window, ts + self.window
        # autoflush is disabled on the application's sessions: alerts staged in this run are
        # matched by _match_in_run, so this query only needs to see stored rows
        return (
            self.db.query(Alert)
            .filter(
                origin_filter,
                *(getattr(Alert, f) == norm[f] for f in self.IDENTITY_FIELDS),
                Alert.status == "OPEN",
                or_(
                    Alert.last_seen >= window_start,
                    and_(Alert.last_seen.is_(None), Alert.timestamp >= window_start)
                ),
                or_(
                    Alert.first_seen <= window_end,
                    and_(Alert.first_seen.is_(None), Alert.timestamp <= window_end)
                )
            )
            .order_by(desc(func.coalesce(Alert.last_seen, Alert.timestamp)))
            .first()
        )
