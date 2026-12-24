import json
import logging
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.json_records import load_json_records

logger = logging.getLogger(__name__)

class WazuhParser(BaseParser):
    """
    Parser for Wazuh JSON alerts.
    Supports single JSON document, array of JSON objects, or line-delimited JSON (JSONL).
    """

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = (self.parse_record(item) for item in load_json_records(content))
        return [ev for ev in events if ev]

    def parse_record(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        # A record with neither a rule nor a log line is not a Wazuh alert
        if not self._section(item, "rule") and not item.get("full_log"):
            return None
        return self._extract_fields(item)

    @staticmethod
    def _section(item: Dict[str, Any], key: str) -> Dict[str, Any]:
        """Returns a nested object, tolerating null or unexpected values."""
        value = item.get(key)
        return value if isinstance(value, dict) else {}

    def _extract_fields(self, item: Dict[str, Any]) -> Dict[str, Any]:
        rule = self._section(item, "rule")
        data = self._section(item, "data")
        agent = self._section(item, "agent")
        # Windows endpoints report their fields under data.win.eventdata
        win_data = self._section(self._section(data, "win"), "eventdata")

        # Source / Destination IPs
        src_ip = data.get("srcip") or data.get("src_ip") or item.get("srcip") or win_data.get("ipAddress")
        dst_ip = data.get("dstip") or data.get("dst_ip") or item.get("dstip")
        
        # Source / Destination Ports
        src_port = data.get("srcport") or data.get("src_port")
        dst_port = data.get("dstport") or data.get("dst_port")

        # Username
        username = data.get("dstuser") or data.get("srcuser") or data.get("user") or item.get("dstuser") or win_data.get("targetUserName")

        # Description & Event Type
        description = rule.get("description") or item.get("full_log") or "Wazuh Alert"
        rule_id = str(rule.get("id", ""))
        raw_groups = rule.get("groups")
        if isinstance(raw_groups, str):
            raw_groups = raw_groups.split(",")
        groups = [str(g).strip() for g in raw_groups] if isinstance(raw_groups, list) else []
        is_windows = "win" in data or any(g.startswith("windows") for g in groups)

        event_type = "wazuh_alert"
        if "authentication_failed" in groups or "authentication_failures" in groups or rule_id in ("5710", "5716"):
            event_type = "windows_failed_logon" if is_windows else "ssh_authentication_failure"
        elif "authentication_success" in groups:
            event_type = "windows_successful_logon" if is_windows else "ssh_login_successful"
        elif "sshd" in groups or "ssh" in groups:
            event_type = "ssh_activity"
        elif "rootcheck" in groups:
            event_type = "rootcheck_anomaly"
        elif "syscheck" in groups:
            event_type = "file_integrity_change"
        elif any("scan" in g for g in groups):
            event_type = "network_scan"
        elif "command" in groups or "powershell" in str(description).lower():
            event_type = "suspicious_command"

        return {
            "source_type": "Wazuh",
            "timestamp": item.get("timestamp"),
            "event_type": event_type,
            "description": str(description),
            "rule_id": rule_id,
            "rule_level": rule.get("level"),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": int(src_port) if src_port and str(src_port).isdigit() else None,
            "destination_port": int(dst_port) if dst_port and str(dst_port).isdigit() else None,
            "username": username,
            "agent_name": agent.get("name"),
            "raw_log": json.dumps(item)
        }
