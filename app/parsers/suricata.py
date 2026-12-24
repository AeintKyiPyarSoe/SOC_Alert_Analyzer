import re
import json
import logging
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.json_records import load_json_records

logger = logging.getLogger(__name__)

class SuricataParser(BaseParser):
    """
    Parser for Suricata EVE JSON log files.
    Extracts security alert records (event_type == 'alert').
    """

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = (self.parse_record(item) for item in load_json_records(content))
        return [ev for ev in events if ev]

    def parse_record(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return self._extract_event(item)

    def _extract_event(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        alert = item.get("alert")
        if not isinstance(alert, dict):
            alert = None
        # If it's an EVE record, process if alert dict exists or event_type is 'alert'
        if not alert and item.get("event_type") != "alert":
            return None

        alert = alert or {}
        signature = str(alert.get("signature") or "Suricata Network Alert")
        signature_id = alert.get("signature_id")
        suricata_severity = alert.get("severity")  # In Suricata: 1=High, 2=Med, 3=Low, 4=Info

        # Map signature to event_type using word-boundary matching
        sig_lower = signature.lower()
        if "scan" in sig_lower or "sweep" in sig_lower:
            event_type = "network_scan"
        elif "brute" in sig_lower or "failed" in sig_lower or "login" in sig_lower:
            event_type = "ssh_authentication_failure"
        elif bool(re.search(r"\bdos\b", sig_lower)) or "denial of service" in sig_lower or "flood" in sig_lower:
            event_type = "denial_of_service"
        elif "exploit" in sig_lower or "cve" in sig_lower:
            event_type = "exploit_attempt"
        elif "powershell" in sig_lower or "shell" in sig_lower:
            event_type = "suspicious_command"
        else:
            event_type = "network_anomaly"

        src_port = item.get("src_port")
        dest_port = item.get("dest_port")

        return {
            "source_type": "Suricata",
            "timestamp": item.get("timestamp"),
            "event_type": event_type,
            "description": signature,
            "signature_id": signature_id,
            "suricata_severity": suricata_severity,
            "source_ip": item.get("src_ip"),
            "destination_ip": item.get("dest_ip"),
            "source_port": int(src_port) if src_port and str(src_port).isdigit() else None,
            "destination_port": int(dest_port) if dest_port and str(dest_port).isdigit() else None,
            "proto": item.get("proto"),
            "raw_log": json.dumps(item)
        }
