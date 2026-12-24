"""
Regression tests for incident risk, stored score breakdowns, deduplication and consistent totals.
"""

import json
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, inspect, text

from app.models.alert import Alert
from app.models.incident import Incident
from app.security.risk_engine import RiskEngine


def ssh_lines(count, ip="45.9.1.1", start=0, verb="Failed password"):
    return "\n".join(
        f"Oct 24 18:{15 + (start + i) // 60:02d}:{(start + i) % 60:02d} h sshd[1]: "
        f"{verb} for root from {ip} port 4915 ssh2"
        for i in range(count)
    )


def upload(client, content, name="auth.log"):
    response = client.post(
        "/api/v1/alerts/upload", files={"file": (name, content.encode())}, data={"source_type": "auto"}
    )
    assert response.status_code == 201, response.text
    return response.json()


def make_alert(origin, **kwargs):
    values = {
        "id": uuid.uuid4(), "timestamp": datetime.now(timezone.utc), "source_type": "Test",
        "telemetry_origin": origin, "event_type": "suspicious_command", "description": "x",
        "source_ip": "10.0.0.9", "severity": "HIGH", "risk_score": 60, "status": "OPEN",
    }
    return Alert(**{**values, **kwargs})


def test_identical_failures_escalate_like_separate_alerts(client, db_session):
    upload(client, ssh_lines(30))
    alert, incident = db_session.query(Alert).one(), db_session.query(Incident).one()
    assert alert.occurrence_count == 30
    assert incident.risk_score >= 75
    assert "Brute Force" in incident.title
    assert alert.severity == "CRITICAL"
    assert alert.risk_factors["correlated_events"] == 30


def test_burst_split_over_uploads_escalates_the_open_incident(client, db_session):
    upload(client, ssh_lines(3))
    before = db_session.query(Incident).one().risk_score
    upload(client, ssh_lines(30, start=3))
    db_session.expire_all()
    assert db_session.query(Incident).one().risk_score > before


def test_slow_recurrence_is_not_a_burst(client, db_session):
    upload(client, "\n".join(
        f"Oct 24 {4 + i // 12:02d}:{(i % 12) * 5:02d}:00 h sshd[1]: "
        "Failed password for root from 45.9.1.1 port 4915 ssh2"
        for i in range(40)
    ))
    assert max(i.risk_score for i in db_session.query(Incident)) < 75


def test_success_after_repeated_failures_is_a_compromise(client, db_session):
    upload(client, ssh_lines(5))
    upload(client, ssh_lines(1, start=20, verb="Accepted password"))
    db_session.expire_all()
    incident = db_session.query(Incident).one()
    assert incident.title.startswith("Compromised Account")
    assert incident.risk_score >= 85


@pytest.mark.parametrize("sequence", [
    [(1, 0, "Failed password"), (1, 5, "Accepted password")],   # one typing mistake
    [(1, 0, "Accepted password"), (5, 5, "Failed password")],   # failures after the login
])
def test_harmless_login_sequences_are_not_a_compromise(client, db_session, sequence):
    for count, start, verb in sequence:
        upload(client, ssh_lines(count, start=start, verb=verb))
    db_session.expire_all()
    assert not any("Compromised" in i.title for i in db_session.query(Incident))


def test_sample_dataset_loaded_twice_is_not_duplicated(client, db_session):
    first = client.post("/api/v1/sample-data/load/wazuh").json()
    count = db_session.query(Alert).count()
    second = client.post("/api/v1/sample-data/load/wazuh").json()
    assert db_session.query(Alert).count() == count == first["unique_alerts"]
    assert second["unique_alerts"] == 0


def test_deleting_alerts_updates_and_removes_the_incident(client, db_session):
    upload(client, ssh_lines(1))
    upload(client, ssh_lines(1).replace("for root", "for admin"))
    ids = [str(a.id) for a in db_session.query(Alert)]
    assert db_session.query(Incident).one().alert_count == 2

    assert client.delete(f"/api/v1/alerts/{ids[0]}").status_code == 200
    db_session.expire_all()
    assert db_session.query(Incident).one().alert_count == 1

    assert client.delete(f"/api/v1/alerts/{ids[1]}").status_code == 200
    db_session.expire_all()
    assert db_session.query(Incident).count() == 0


@pytest.mark.parametrize("preload_limit", [20000, 0])
def test_repeated_import_matches_stored_alerts(client, db_session, monkeypatch, preload_limit):
    """The bulk lookup and the lookup per event must recognize the same stored alerts."""
    from app.security.ingestion import AlertIngestor
    monkeypatch.setattr(AlertIngestor, "MAX_PRELOADED_ALERTS", preload_limit)
    log = "\n".join(ssh_lines(2, ip=f"45.9.1.{n}", start=n) for n in range(20))
    assert upload(client, log)["unique_alerts"] == 20
    assert upload(client, log)["unique_alerts"] == 0
    db_session.expire_all()
    assert {a.occurrence_count for a in db_session.query(Alert)} == {4}
    assert db_session.query(Incident).count() == 20

    # Closed alerts are not reopened by a new import
    db_session.query(Alert).update({"status": "RESOLVED"})
    db_session.commit()
    assert upload(client, log)["unique_alerts"] == 20


def test_import_extends_a_stored_incident_with_correct_totals(client, db_session):
    """Totals of a stored incident plus new alerts must equal the totals of a single import."""
    users = ("root", "admin", "test")
    parts = [ssh_lines(4, start=10 * n).replace("for root", f"for {user}") for n, user in enumerate(users)]
    for part in parts:
        upload(client, part)
    db_session.expire_all()
    incident = db_session.query(Incident).one()
    stepwise = (incident.alert_count, incident.risk_score, incident.title, incident.description)

    db_session.query(Alert).delete()
    db_session.query(Incident).delete()
    db_session.commit()
    upload(client, "\n".join(parts))
    db_session.expire_all()
    incident = db_session.query(Incident).one()
    assert (incident.alert_count, incident.risk_score, incident.title, incident.description) == stepwise


def test_large_import_meets_the_performance_requirement(client):
    """NFR-PERF-01: the largest accepted import (5,000 events, all distinct) within seconds. Generous limit for CI."""
    import time
    log = "\n".join(ssh_lines(1, ip=f"45.{n % 200}.{n // 200}.7", start=n % 2000) for n in range(5000))
    started = time.perf_counter()
    assert upload(client, log)["unique_alerts"] == 5000
    assert time.perf_counter() - started < 30


def test_drill_and_genuine_alerts_get_separate_incidents(db_session):
    from app.security.correlator import IncidentCorrelator
    db_session.add_all([make_alert("HOST_TELEMETRY"), make_alert("SECURITY_DRILL")])
    db_session.commit()
    IncidentCorrelator.correlate_alerts(db_session)
    assert db_session.query(Incident).count() == 2


def test_guest_does_not_see_incidents_without_alerts(unauthenticated_client, db_session):
    now = datetime.now(timezone.utc)
    incident = Incident(
        id=uuid.uuid4(), title="Private case", description="d", risk_score=90, status="OPEN",
        first_seen=now, last_seen=now, alert_count=1
    )
    db_session.add(incident)
    db_session.commit()
    assert unauthenticated_client.get("/api/v1/incidents").json() == []
    assert unauthenticated_client.get(f"/api/v1/incidents/{incident.id}").status_code == 401
    assert "Private case" not in unauthenticated_client.get("/incidents").text
    assert unauthenticated_client.get(f"/incidents/{incident.id}").status_code == 401


def test_page_and_api_report_the_same_totals(client, db_session):
    db_session.add_all([
        make_alert("HISTORICAL_LOG"),
        make_alert("HISTORICAL_LOG", status="FALSE_POSITIVE"),
        make_alert("SIMULATED_DEMO"),
    ])
    db_session.commit()
    stats = client.get("/api/v1/dashboard/stats").json()
    page = client.get("/").text
    embedded = page.split('id="initial-stats" type="application/json">')[1].split("</script>")[0]
    assert json.loads(embedded) == stats
    assert stats["false_positive_count"] == 1


def test_alert_list_filters(client, db_session):
    db_session.add_all([
        make_alert("HISTORICAL_LOG", status="RESOLVED", risk_score=20),
        make_alert("HISTORICAL_LOG", status="FALSE_POSITIVE", risk_score=90),
        make_alert("HISTORICAL_LOG"),
    ])
    db_session.commit()
    params = {"status": "RESOLVED,FALSE_POSITIVE", "sort": "priority"}
    assert [r["risk_score"] for r in client.get("/api/v1/alerts", params=params).json()] == [90, 20]
    page = client.get("/alerts", params={"limit": 2, "severity": "HIGH"}).text
    assert "of <strong>3</strong>" in page
    assert "offset=2" in page and "severity=HIGH" in page


def test_score_explanation_adds_up(client, db_session):
    upload(client, ssh_lines(1))
    alert = db_session.query(Alert).one()
    factors = alert.risk_factors
    total = sum(factors[key] for key, _ in RiskEngine.FACTOR_LABELS) - factors["false_positive_dampener"]
    assert min(100, max(0, total)) == factors["final_score"] == alert.risk_score
    detail = client.get(f"/api/v1/alerts/{alert.id}").json()["alert"]
    assert detail["score_explanation"].startswith(f"Score {alert.risk_score}/100 = ")
    assert "breakdown was not recorded" in RiskEngine.explain(50, None)


def test_existing_database_receives_the_new_column(tmp_path, monkeypatch):
    from app.database import connection
    engine = create_engine(f"sqlite:///{(tmp_path / 'old.db').as_posix()}")
    connection.Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE alerts DROP COLUMN risk_factors"))
    monkeypatch.setattr(connection, "engine", engine)
    connection.init_db()
    connection.init_db()
    assert "risk_factors" in {c["name"] for c in inspect(engine).get_columns("alerts")}
    engine.dispose()


def test_api_docs_pages_may_load_their_scripts(client):
    assert "cdn.jsdelivr.net" in client.get("/docs").headers["content-security-policy"]
    assert "cdn.jsdelivr.net" not in client.get("/").headers["content-security-policy"]
