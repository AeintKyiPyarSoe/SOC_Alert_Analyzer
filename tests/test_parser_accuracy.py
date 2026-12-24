"""
Regression tests for telemetry that was rejected, misclassified or silently dropped before v1.2.17.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.models.alert import Alert
from app.parsers import detect_source_type, get_parser
from app.parsers.firewall import FirewallParser
from app.parsers.generic_log import GenericLogParser
from app.parsers.linux_auth import LinuxAuthParser
from app.parsers.timestamps import parse_timestamp
from app.parsers.wazuh import WazuhParser
from app.parsers.web_access import WebAccessParser
from app.parsers.windows_event import WindowsEventParser
from app.security.normalizer import AlertNormalizer

SAMPLES = Path(__file__).resolve().parent.parent / "sample_alerts"
WAZUH = json.loads((SAMPLES / "wazuh_alerts.json").read_text(encoding="utf-8"))
SURICATA = [
    json.loads(line)
    for line in (SAMPLES / "suricata_eve.json").read_text(encoding="utf-8").splitlines() if line.strip()
]


def upload(client, name, content, source_type="auto"):
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    return client.post("/api/v1/alerts/upload", files={"file": (name, data)}, data={"source_type": source_type})


# --- Upload formats ---------------------------------------------------------------------------

def test_mixed_tool_export_keeps_every_record(client, db_session):
    records = WAZUH + SURICATA
    response = upload(client, "mixed.json", json.dumps(records))
    assert response.status_code == 201
    assert response.json()["source_type_used"] == "mixed"
    assert response.json()["alerts_count"] == len(records)
    assert {a.source_type for a in db_session.query(Alert)} == {"Wazuh", "Suricata"}


@pytest.mark.parametrize("name", ["events.jsonl", "events.ndjson"])
def test_json_lines_extensions_accepted(client, name):
    line = '{"event_type":"web_sql_injection","description":"SQLi","source_ip":"8.8.4.4"}'
    assert upload(client, name, f"{line}\n{line}\n").status_code == 201


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_windows_text_encodings_accepted(client, encoding):
    response = upload(client, "export.json", json.dumps(WAZUH).encode(encoding))
    assert response.status_code == 201
    assert response.json()["alerts_count"] == len(WAZUH)


def test_malformed_json_is_rejected_not_reinterpreted(client):
    broken = '{\n  "description": "x",\n  "source_ip": "1.2.3.4",\n'
    assert upload(client, "broken.json", broken).status_code == 422


def test_unrelated_csv_is_rejected(client):
    assert upload(client, "prices.csv", "product,price\napple,3\npear,4\n").status_code == 422


def test_wazuh_null_sections_do_not_abort_the_file():
    records = [{"rule": None, "agent": None, "data": None, "full_log": "x"}, WAZUH[0]]
    assert len(WazuhParser().parse(json.dumps(records))) == 2


@pytest.mark.parametrize("content,expected", [
    ("#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2026-10-01 10:00:00 1.2.3.4 GET /a 200", "web"),
    ("Oct 24 18:15:20 h kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP", "firewall"),
    ('{"Id": 4625, "Message": "An account failed to log on."}', "windows"),
])
def test_source_detection(content, expected):
    assert detect_source_type(content) == expected
    assert get_parser(expected) is not None


# --- Linux authentication ---------------------------------------------------------------------

def test_openssh_9_8_process_name():
    line = "Oct 24 18:15:20 host sshd-session[912]: Failed password for root from 45.9.1.1 port 4915 ssh2"
    assert LinuxAuthParser().parse(line)[0]["event_type"] == "ssh_authentication_failure"


def test_rsyslog_repeated_message_counts_every_attempt(client, db_session):
    line = (
        "Oct 24 18:15:20 h sshd[9]: message repeated 12 times: "
        "[ Failed password for root from 45.9.1.1 port 4915 ssh2]"
    )
    assert upload(client, "auth.log", line).json()["alerts_count"] == 12
    assert db_session.query(Alert).one().occurrence_count == 12


# --- Firewall ---------------------------------------------------------------------------------

def test_allowed_traffic_is_not_reported_as_blocked():
    lines = "\n".join([
        "Oct 24 18:15:20 h kernel: [UFW ALLOW] IN=eth0 OUT= SRC=45.9.1.2 DST=10.0.0.1 PROTO=TCP SPT=1 DPT=443",
        "Oct 24 18:15:21 h kernel: [UFW AUDIT] IN=eth0 OUT= SRC=45.9.1.2 DST=10.0.0.1 PROTO=TCP SPT=1 DPT=443",
        "2026-09-10 12:00:00 ALLOW TCP 1.2.3.4 5.6.7.8 80 80 0 - 0 0 0 - - - RECEIVE",
    ])
    assert FirewallParser().parse(lines) == []


def test_pfsense_filterlog_block():
    line = (
        "Oct 24 18:15:20 fw filterlog[123]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,"
        "203.0.113.9,198.51.100.2,51000,22,0,S,1,,64240,,mss"
    )
    event = FirewallParser().parse(line)[0]
    assert event["source_ip"] == "203.0.113.9"
    assert event["destination_ip"] == "198.51.100.2"
    assert event["destination_port"] == 22
    assert FirewallParser().parse(line.replace(",block,", ",pass,")) == []


# --- Web access -------------------------------------------------------------------------------

def request_line(uri, status=200):
    return f'45.9.1.3 - - [24/Oct/2026:18:15:20 +0000] "GET {uri} HTTP/2" {status} 5 "-" "Mozilla/5.0"'


@pytest.mark.parametrize("uri", [
    "/item?id=1+UNION+SELECT+user,pass+FROM+users",
    "/item?id=1%2527%2520OR%25201%253D1",
    "/item?id=1/**/UNION/**/SELECT/**/1",
    "/item?id=1';DROP TABLE users",
    "/item?name=admin'--",
])
def test_sql_injection_variants(uri):
    assert [e["event_type"] for e in WebAccessParser().parse(request_line(uri))] == ["web_sql_injection"]


@pytest.mark.parametrize("uri", [
    "/my--page", "/select-from-our-menu", "/docs/a--b?x=1", "/search?q=select+a+gift", "/union/station",
])
def test_ordinary_urls_are_not_attacks(uri):
    assert WebAccessParser().parse(request_line(uri)) == []


def test_iis_w3c_log():
    log = (
        "#Software: Microsoft Internet Information Services 10.0\n"
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status\n"
        "2026-10-01 10:00:00 10.0.0.5 GET /p.aspx id=1+UNION+SELECT+1 443 - 203.0.113.9 Mozilla/5.0 200\n"
        "2026-10-01 10:00:01 10.0.0.5 GET /ok.aspx - 443 - 203.0.113.9 Mozilla/5.0 200\n"
    )
    events = WebAccessParser().parse(log)
    assert len(events) == 1
    assert (events[0]["source_ip"], events[0]["destination_port"]) == ("203.0.113.9", 443)


# --- Windows events ---------------------------------------------------------------------------

def xml_event(event_id, provider, data):
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='{provider}'/><EventID>{event_id}</EventID>"
        "<TimeCreated SystemTime='2026-10-01T10:00:00.1234567Z'/></System>"
        f"<EventData>{fields}</EventData></Event>"
    )


def test_event_id_of_another_provider_is_not_sysmon():
    event = WindowsEventParser().parse(xml_event(1, "Microsoft-Windows-Kernel-General", {"NewTime": "x"}))[0]
    assert event["event_type"] == "windows_event"
    assert event["source_type"] == "Windows_Event"


def test_xml_and_json_classify_sysmon_network_events_alike():
    data = {"Image": r"C:\Users\Public\a.exe", "DestinationIp": "203.0.113.9", "DestinationPort": "4444"}
    from_xml = WindowsEventParser().parse(xml_event(3, "Microsoft-Windows-Sysmon", data))[0]
    record = {"EventID": 3, "ProviderName": "Microsoft-Windows-Sysmon", **data}
    from_json = WindowsEventParser().parse(json.dumps(record))[0]
    assert from_xml["event_type"] == from_json["event_type"] == "sysmon_suspicious_network"


def test_failed_logon_names_the_target_account():
    message = (
        "An account failed to log on.\n\nSubject:\n\tAccount Name:\t\tHOST$\n\n"
        "Account For Which Logon Failed:\n\tAccount Name:\t\tnicole\n"
    )
    assert WindowsEventParser().parse(json.dumps({"Id": 4625, "Message": message}))[0]["username"] == "nicole"


def test_consecutive_xml_events_without_root():
    data = {"TargetUserName": "a", "IpAddress": "203.0.113.9"}
    one = xml_event(4625, "Microsoft-Windows-Security-Auditing", data)
    assert len(WindowsEventParser().parse(one + "\n" + one)) == 2


# --- Generic input, timestamps and normalization ----------------------------------------------

def test_generic_severity_and_technique_are_used():
    raw = GenericLogParser().parse(
        "time,description,severity,mitre_technique,src_ip\n2026-10-01T10:00:00Z,Custom,critical,T1059,8.8.8.8\n"
    )
    norm = AlertNormalizer.normalize(raw[0])
    assert norm["severity"] == "CRITICAL"
    assert norm["mitre_technique"] == "T1059"
    assert norm["is_valid_timestamp"] is True


def test_missing_timestamp_is_flagged():
    raw = GenericLogParser().parse('{"description": "no time", "source_ip": "8.8.8.8"}')[0]
    assert AlertNormalizer.normalize(raw)["is_valid_timestamp"] is False


def test_syslog_date_without_year_is_never_in_the_future():
    now = datetime(2027, 1, 2, tzinfo=timezone.utc)
    assert parse_timestamp("Dec 31 18:15:20", now=now) == datetime(2026, 12, 31, 18, 15, 20, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", [
    "/Date(1790848800000)/", 1790848800, "1790848800000", "2026-10-01T10:00:00Z", "01/Oct/2026:12:00:00 +0200",
])
def test_timestamp_formats(value):
    assert parse_timestamp(value) == datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)
