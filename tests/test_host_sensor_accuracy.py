"""
Regression tests for the host sensor: firewall rules, event logs, recurring findings and cancelled scans.
"""

import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.models.alert import Alert
from app.security import windows_firewall
from app.security.auth import Role, User
from app.security.host_sensor import HostSecuritySensor, host_sensor
from app.security.stream import stream_manager


def utc_now():
    return datetime.now(timezone.utc)


# --- Firewall ---------------------------------------------------------------------------------

def rule(**fields):
    base = {"Action": "Allow", "Active": "TRUE", "Dir": "In", "Protocol": "6"}
    return windows_firewall.parse_rule("v2.33|" + "|".join(f"{k}={v}" for k, v in {**base, **fields}.items()) + "|")


@pytest.mark.parametrize("rules,expected", [
    ([rule(LPort="445", App="System")], "ALLOW"),
    ([rule(LPort="445"), rule(LPort="445", Action="Block")], "BLOCK"),
    ([rule(LPort="445", Active="FALSE")], "DEFAULT_BLOCK"),
    ([rule(LPort="445", Dir="Out")], "DEFAULT_BLOCK"),
    ([rule(LPort="445", Protocol="17")], "DEFAULT_BLOCK"),
    ([rule(LPort="4450")], "DEFAULT_BLOCK"),
    ([rule(LPort2_10="440-450")], "ALLOW"),
    (None, "UNKNOWN"),
])
def test_port_rules(monkeypatch, rules, expected):
    monkeypatch.setattr(windows_firewall, "read_rules", lambda: rules)
    monkeypatch.setattr(windows_firewall, "allows_inbound_by_default", lambda: False)
    assert windows_firewall.inspect_port(445) == expected


def test_program_rule_applies_only_to_its_program(monkeypatch):
    monkeypatch.setattr(windows_firewall, "read_rules", lambda: [rule(App=r"C:\apps\server.exe")])
    monkeypatch.setattr(windows_firewall, "allows_inbound_by_default", lambda: False)
    assert windows_firewall.inspect_port(8080, exe=r"C:\apps\other.exe") == "DEFAULT_BLOCK"


def test_port_opened_by_a_rule_is_not_called_filtered(monkeypatch):
    sensor = HostSecuritySensor()
    monkeypatch.setattr(sensor, "is_firewall_enabled", lambda: True)
    monkeypatch.setattr(sensor, "inspect_port_firewall_rule", lambda *a, **k: {"rule_status": "ALLOW_RULE_FOUND"})
    result = sensor.assess_socket_reachability("192.168.1.10", 445)
    assert result["firewall_mitigation"] == "ALLOWED_BY_RULE"
    assert result["exposure_tier"] == "HIGH"


def test_disabled_profile_is_reported_once(monkeypatch):
    sensor = HostSecuritySensor()
    sensor.os_type = "Windows"
    monkeypatch.setattr(windows_firewall, "profile_states", lambda: {"Domain": True, "Private": True, "Public": False})
    events = sensor.audit_firewall_posture()
    assert len(events) == 1
    assert "(Public)" in events[0]["description"]
    assert sensor.audit_firewall_posture() == []


# --- Processes --------------------------------------------------------------------------------

def process(name, cmdline):
    proc = MagicMock(pid=4321)
    proc.create_time.return_value = 1.0
    proc.name.return_value = name
    proc.exe.return_value = rf"C:\Windows\System32\{name}"
    proc.cmdline.return_value = cmdline.split(" ")
    proc.username.return_value = "u"
    proc.parent.return_value = None
    return proc


@pytest.mark.parametrize("name,cmdline", [
    ("rundll32.exe", r"rundll32.exe C:\windows\system32\comsvcs.dll, MiniDump 624 C:\t\l.dmp full"),
    ("rundll32.exe", r"rundll32 comsvcs.dll,#24 624 l.dmp full"),
    ("procdump64.exe", "procdump64.exe -accepteula -ma lsass.exe l.dmp"),
])
def test_credential_dumping_reported_once(name, cmdline):
    events = HostSecuritySensor()._analyze_single_process(process(name, cmdline))
    assert [e["mitre_technique"] for e in events] == ["T1003"]


def test_procdump_of_another_process_is_not_credential_dumping():
    assert HostSecuritySensor()._analyze_single_process(process("procdump.exe", "procdump.exe -ma notepad.exe")) == []


def test_shadow_copy_deletion_has_its_own_event_type():
    events = HostSecuritySensor()._analyze_single_process(process("vssadmin.exe", "vssadmin.exe delete shadows /all"))
    assert [(e["event_type"], e["mitre_technique"]) for e in events] == [("inhibit_system_recovery", "T1490")]


# --- Windows event logs -----------------------------------------------------------------------

EVENT = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>"
    "<TimeCreated SystemTime='{time}'/><EventRecordID>7</EventRecordID></System><EventData>"
    "<Data Name='TargetUserName'>nicole</Data><Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>"
)


def windows_sensor(monkeypatch, output):
    sensor = HostSecuritySensor()
    sensor.os_type = "Windows"
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output, returncode=0))
    return sensor


def test_failed_logon_from_event_log_is_stored_once(monkeypatch, db_session):
    output = EVENT.format(time=utc_now().isoformat()) + "<!-- readable:Security -->"
    sensor = windows_sensor(monkeypatch, output)
    events = sensor.audit_event_logs()
    assert len(events) == 1
    assert events[0]["event_type"] == "windows_failed_logon"
    assert (events[0]["username"], events[0]["source_ip"]) == ("nicole", "203.0.113.9")
    assert sensor.security_log_accessible is True
    assert sensor.audit_event_logs() == []
    sensor._ingest_events(events, db_session)

    # After a restart the last minutes are read again
    restarted = windows_sensor(monkeypatch, output)
    assert restarted._ingest_events(restarted.audit_event_logs(), db_session) == []
    assert db_session.query(Alert).one().occurrence_count == 1


def test_unreadable_security_log_is_reported(monkeypatch):
    sensor = windows_sensor(monkeypatch, "")
    assert sensor.audit_event_logs() == []
    assert sensor.security_log_accessible is False


def test_failed_event_query_is_repeated(monkeypatch):
    sensor = windows_sensor(monkeypatch, "")
    before = sensor.last_log_poll_time

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("powershell", 8)

    monkeypatch.setattr(subprocess, "run", timeout)
    assert sensor.audit_event_logs() == []
    assert sensor.last_log_poll_time == before


# --- Scans ------------------------------------------------------------------------------------

def test_continuing_condition_updates_the_same_alert(db_session):
    """The sensor must report again before the alert deduplication window has passed."""
    sensor = HostSecuritySensor()
    start = utc_now()
    finding = {"source_type": "Host_Security_Posture", "event_type": "host_firewall_disabled", "description": "off"}
    assert not sensor._is_signature_seen_recent("fw")
    sensor._ingest_events([{**finding, "timestamp": start.isoformat()}], db_session)

    sensor.seen_signatures["fw"] = utc_now() - timedelta(seconds=290)
    assert not sensor._is_signature_seen_recent("fw")
    again = {**finding, "timestamp": (start + timedelta(seconds=290)).isoformat()}
    assert sensor._ingest_events([again], db_session) == []
    assert db_session.query(Alert).one().occurrence_count == 2


def test_cancelled_scan_reports_its_findings_next_time(monkeypatch, db_session):
    sensor = HostSecuritySensor()

    def audit():
        if sensor._is_signature_seen_recent("port"):
            return []
        return [{
            "source_type": "Host_Network_Sensor", "event_type": "insecure_listening_port",
            "description": "p", "timestamp": utc_now().isoformat(),
        }]

    def cancelled_audit():
        events = audit()
        sensor.request_cancellation()
        return events

    monkeypatch.setattr(sensor, "audit_new_processes", lambda: [])
    monkeypatch.setattr(sensor, "audit_startup_folder", lambda: [])
    monkeypatch.setattr(sensor, "audit_network_sockets", cancelled_audit)
    monkeypatch.setattr(stream_manager, "host_monitoring_active", True)
    assert sensor.run_fast_audit(db_session, check_active=True) == []
    assert db_session.query(Alert).count() == 0

    sensor.reset_cancellation()
    monkeypatch.setattr(sensor, "audit_network_sockets", audit)
    assert len(sensor.run_fast_audit(db_session, check_active=True)) == 1


def test_audit_reports_the_incidents_it_created(client, monkeypatch):
    finding = {
        "source_type": "Host_Process_Sensor", "event_type": "suspicious_command", "description": "audit incident",
        "timestamp": utc_now().isoformat(), "source_ip": "127.0.0.1",
    }
    monkeypatch.setattr(host_sensor, "audit_processes", lambda: [finding])
    for name in ("audit_network_sockets", "audit_startup_folder", "audit_firewall_posture", "audit_event_logs"):
        monkeypatch.setattr(host_sensor, name, lambda: [])
    data = client.post("/api/v1/host/audit").json()
    assert (data["findings_count"], data["incidents_created"]) == (1, 1)


# --- Live stream ------------------------------------------------------------------------------

class RecordingSocket:
    def __init__(self):
        self.messages = []

    async def send_json(self, message):
        self.messages.append(message)


@pytest.mark.anyio
async def test_guests_receive_only_simulated_stream_messages():
    guest, analyst = RecordingSocket(), RecordingSocket()
    stream_manager.active_connections[guest] = User(username="anonymous", role=Role.VIEWER)
    stream_manager.active_connections[analyst] = User(username="analyst", role=Role.ANALYST)
    try:
        for origin in ("SECURITY_DRILL", "HISTORICAL_LOG", None):
            await stream_manager.broadcast({"type": "LIVE_THREAT", "origin": origin, "alert": None})
        disguised = {"telemetry_origin": "HOST_TELEMETRY"}
        await stream_manager.broadcast({"type": "LIVE_THREAT", "origin": "SIMULATED_DEMO", "alert": disguised})
        assert guest.messages == []
        assert len(analyst.messages) == 4

        simulated = {"telemetry_origin": "SIMULATED_DEMO"}
        await stream_manager.broadcast({"type": "LIVE_THREAT", "origin": "SIMULATED_DEMO", "alert": simulated})
        assert len(guest.messages) == 1
    finally:
        stream_manager.active_connections.pop(guest, None)
        stream_manager.active_connections.pop(analyst, None)
