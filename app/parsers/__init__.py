import re

from app.parsers.base import BaseParser
from app.parsers.wazuh import WazuhParser
from app.parsers.suricata import SuricataParser
from app.parsers.linux_auth import LinuxAuthParser
from app.parsers.windows_event import WindowsEventParser
from app.parsers.web_access import WebAccessParser
from app.parsers.firewall import FirewallParser
from app.parsers.generic_log import GenericLogParser
from app.parsers.mixed import MixedJsonParser
from app.parsers.json_records import classify_record, load_json_records

def get_parser(source_type: str) -> BaseParser:
    source = source_type.strip().lower()
    if source == "mixed":
        return MixedJsonParser()
    if "windows" in source or "winevent" in source or "evtx" in source:
        return WindowsEventParser()
    elif "web" in source or "apache" in source or "nginx" in source or "iis" in source:
        return WebAccessParser()
    elif "firewall" in source or "iptables" in source or "ufw" in source or "filterlog" in source:
        return FirewallParser()
    elif "wazuh" in source:
        return WazuhParser()
    elif "suricata" in source or "eve" in source:
        return SuricataParser()
    elif "linux" in source or "auth" in source:
        return LinuxAuthParser()
    elif "generic" in source or "csv" in source:
        return GenericLogParser()
    
    # Fallback to generic
    return GenericLogParser()

def detect_source_type(content: str) -> str:
    """
    Detects which tool produced a log.

    Valid JSON is classified record by record, so exports that combine several tools are
    reported as "mixed". Everything else is recognized from characteristic text.
    """
    content = content.lstrip("\ufeff").strip()

    if content.startswith(("{", "[")):
        kinds = {classify_record(item) for item in load_json_records(content)}
        if len(kinds) > 1:
            return "mixed"
        return kinds.pop() if kinds else "generic"

    sample = content[:4000].lower()

    # Windows Event Log (XML, Text)
    if re.search(r"<events?[\s>]", sample) or "event id:" in sample or "microsoft-windows" in sample:
        return "windows"

    # Web Server Access Log (Apache / Nginx / IIS W3C)
    if "cs-uri-stem" in sample or "microsoft internet information services" in sample:
        return "web"

    # Firewall Log. Checked before auth logs: both are syslog files
    if (
        "[ufw " in sample
        or "filterlog" in sample
        or "microsoft windows firewall" in sample
        or ("src=" in sample and "dst=" in sample and "proto=" in sample)
        or re.search(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:drop|allow|open|close|info-events-lost) (?:tcp|udp|icmp|\d+|-) ", sample, re.MULTILINE)
    ):
        return "firewall"

    # Linux Authentication Log
    if re.search(r"\bsshd(?:-session)?\[|\bsudo(?:\[\d+\])?:|failed password", sample):
        return "linux_auth"

    if re.search(r'"(?:get|post|put|head|delete|options|patch|connect|propfind|trace) [^\n]*" \d{3} ', sample):
        return "web"

    return "generic"

__all__ = [
    "BaseParser",
    "WazuhParser",
    "SuricataParser",
    "LinuxAuthParser",
    "WindowsEventParser",
    "WebAccessParser",
    "FirewallParser",
    "GenericLogParser",
    "MixedJsonParser",
    "get_parser",
    "detect_source_type"
]
