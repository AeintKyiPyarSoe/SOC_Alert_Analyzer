import csv
import io
import json
import logging
import re
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.json_records import load_json_records

logger = logging.getLogger(__name__)

class GenericLogParser(BaseParser):
    """
    Parser for generic security logs in JSON, JSONL or CSV format.
    Allows importing alerts from any custom tool, script, antivirus, or CSV report.

    A record must carry at least one recognizable security field; unrelated data is
    rejected rather than turned into placeholder alerts.
    """

    DESCRIPTION_KEYS = ("description", "message", "title", "alert")
    EVENT_TYPE_KEYS = ("event_type", "classification", "category")
    SOURCE_IP_KEYS = ("source_ip", "src_ip", "src", "ip")
    DESTINATION_IP_KEYS = ("destination_ip", "dest_ip", "dst_ip", "dst")
    MITRE_KEYS = ("mitre_technique", "mitre_attack", "technique_id")

    def parse(self, content: str) -> List[Dict[str, Any]]:
        content = content.lstrip("\ufeff").strip()
        if not content:
            return []

        # JSON input is never reinterpreted as CSV: broken JSON must be reported, not guessed
        if content.startswith("[") or content.startswith("{"):
            rows = load_json_records(content)
        else:
            header = content.split("\n", 1)[0]
            delimiter = max((",", ";", "\t"), key=header.count)
            try:
                rows = list(csv.DictReader(io.StringIO(content), delimiter=delimiter))
            except csv.Error as e:
                logger.debug(f"CSV parsing error: {e}")
                return []

        events = (self.parse_record(row) for row in rows)
        return [ev for ev in events if ev]

    def parse_record(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return self._from_dict(item)

    def _from_dict(self, d: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        # Normalize key names to lowercase
        lower_d = {k.lower().strip(): v for k, v in d.items() if isinstance(k, str)}

        def pick(*keys: str) -> Optional[str]:
            for key in keys:
                value = lower_d.get(key)
                if value not in (None, "", [], {}):
                    return value if isinstance(value, str) else (
                        json.dumps(value) if isinstance(value, (dict, list)) else str(value)
                    )
            return None

        desc = pick(*self.DESCRIPTION_KEYS)
        event_type = pick(*self.EVENT_TYPE_KEYS)
        src_ip = pick(*self.SOURCE_IP_KEYS)
        dst_ip = pick(*self.DESTINATION_IP_KEYS)
        if not any((desc, event_type, src_ip, dst_ip)):
            return None

        src_port = pick("source_port", "src_port", "sport")
        dst_port = pick("destination_port", "dest_port", "dst_port", "dport")
        mitre = (pick(*self.MITRE_KEYS) or "").strip().upper()

        event = {
            "source_type": pick("source_type", "source") or "Generic_Log",
            "timestamp": lower_d.get("timestamp") or lower_d.get("@timestamp") or lower_d.get("time") or lower_d.get("date"),
            "event_type": re.sub(r"\s+", "_", (event_type or "security_anomaly").strip()).lower(),
            "description": desc or "Security Anomaly",
            "reported_severity": pick("severity", "priority"),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": int(src_port) if src_port and src_port.isdigit() else None,
            "destination_port": int(dst_port) if dst_port and dst_port.isdigit() else None,
            "username": pick("username", "user", "account"),
            "raw_log": json.dumps(d)
        }
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", mitre):
            event["mitre_technique"] = mitre
        return event
