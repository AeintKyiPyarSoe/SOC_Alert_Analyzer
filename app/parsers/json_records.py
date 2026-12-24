"""Shared helpers for reading and classifying JSON security telemetry."""

import json
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

# Top-level event_type values written by Suricata's EVE logger
SURICATA_EVE_TYPES = {
    "alert", "anomaly", "dns", "http", "http2", "tls", "ssh", "flow", "netflow", "fileinfo",
    "stats", "smtp", "smb", "dhcp", "nfs", "rdp", "krb5", "ftp", "ftp_data", "tftp", "snmp",
    "sip", "mqtt", "drop", "quic", "ike", "rfb", "packet"
}

_WINDOWS_ID_KEYS = ("EventID", "EventId", "eventid", "Id", "event_id")
_WINDOWS_CONTEXT_KEYS = (
    "TimeCreated", "TimeGenerated", "Channel", "Provider", "Provider_Name", "ProviderName",
    "LogName", "EventData", "Computer", "MachineName", "Message"
)


def load_json_records(content: str) -> List[Dict[str, Any]]:
    """
    Reads a JSON array, a single JSON object, or line-delimited JSON (JSONL / NDJSON).
    Malformed lines in line-delimited files are skipped. Returns [] when nothing is valid JSON.
    """
    content = content.lstrip("\ufeff").strip()
    if not content:
        return []
    try:
        parsed = json.loads(content)
        items = parsed if isinstance(parsed, list) else [parsed]
        return [i for i in items if isinstance(i, dict)]
    except json.JSONDecodeError:
        pass

    records = []
    skipped = 0
    for line in content.splitlines():
        line = line.strip().rstrip(",")
        if not line.startswith("{"):
            skipped += bool(line)
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(item, dict):
            records.append(item)
    if skipped:
        logger.warning(f"Skipped {skipped} line(s) that are not valid JSON objects.")
    return records


def classify_record(item: Dict[str, Any]) -> str:
    """Identifies which security tool produced a single JSON record."""
    rule = item.get("rule")
    if isinstance(rule, dict) and any(k in rule for k in ("id", "level", "groups", "description")):
        # Checked before Windows: Wazuh wraps Windows events in data.win
        return "wazuh"

    if isinstance(item.get("alert"), dict):
        return "suricata"
    if (
        str(item.get("event_type", "")).lower() in SURICATA_EVE_TYPES
        and "source_type" not in item
        and "description" not in item
    ):
        return "suricata"

    event = item.get("Event")
    if isinstance(item.get("winlog"), dict) or (isinstance(event, dict) and "System" in event):
        return "windows"
    if any(k in item for k in _WINDOWS_ID_KEYS) and any(k in item for k in _WINDOWS_CONTEXT_KEYS):
        return "windows"

    return "generic"
