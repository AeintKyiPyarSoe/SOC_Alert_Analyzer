import re
import json
import logging
import defusedxml.ElementTree as ET
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.json_records import load_json_records
from app.parsers.timestamps import to_iso_or_original

logger = logging.getLogger(__name__)

class WindowsEventParser(BaseParser):
    """
    Parser for real-world Windows Event Logs.
    Supports JSON exports, XML exports (wevtutil / Event Viewer), and text log dumps.
    Covers critical defensive events:
      - 4625: Failed Logon (Brute Force)
      - 4624: Successful Logon (unusual remote/network logon)
      - 4688: Process Creation with Command Line
      - 7045: New Service Installed (Persistence)
      - 4698: Scheduled Task Created (Persistence)
      - 4720: User Account Created (Local Account)
      - 4728/4732: User Added to Privileged Group
      - 1102 / 104: Audit/System Log Cleared (Defense Evasion)
      - 1116 / 1117: Windows Defender Malware / Threat Detected
      - 4104: PowerShell Script Block Execution

    Event IDs are only unique per provider. The low Sysmon IDs (1, 3, 7, ...) are interpreted
    as Sysmon only when the record names Sysmon or does not name a provider at all.
    """

    EVENT_ID_MAP = {
        # Sysmon Specific Event IDs (Microsoft-Windows-Sysmon/Operational)
        1: ("sysmon_process_creation", "Sysmon Process Creation"),
        3: ("sysmon_network_connection", "Sysmon Network Connection Detected"),
        7: ("sysmon_image_loaded", "Sysmon Module / DLL Image Loaded"),
        8: ("sysmon_create_remote_thread", "Sysmon CreateRemoteThread Detected (Process Injection)"),
        10: ("sysmon_process_access", "Sysmon ProcessAccess Detected (LSASS / Memory Access)"),
        11: ("sysmon_file_created", "Sysmon File Created"),
        12: ("sysmon_registry_event", "Sysmon Registry Object Created / Deleted"),
        13: ("sysmon_registry_event", "Sysmon Registry Value Set (Persistence Run Key)"),
        22: ("sysmon_dns_query", "Sysmon DNS Query Detected"),
        25: ("sysmon_process_tampering", "Sysmon Process Tampering Detected"),
        # Critical Windows Security & System Event IDs
        4625: ("windows_failed_logon", "Windows Failed Logon / Bad Password Attempt"),
        4624: ("windows_successful_logon", "Windows Successful Logon"),
        4688: ("windows_process_creation", "Windows Process Created"),
        4672: ("windows_special_privileges", "Special Privileges Assigned to New Logon"),
        4776: ("windows_ntlm_auth", "NTLM Credential Validation Attempt"),
        5140: ("windows_network_share", "Network Share Object Accessed (SMB)"),
        5145: ("windows_network_share_detailed", "Network Share Object Checked for Access"),
        7045: ("windows_service_installed", "Windows Service Installed"),
        4698: ("windows_scheduled_task", "Windows Scheduled Task Created"),
        4720: ("windows_account_created", "Windows User Account Created"),
        4728: ("windows_privilege_escalation", "User Added to Privileged Security Group"),
        4732: ("windows_privilege_escalation", "User Added to Local Administrators Group"),
        1102: ("windows_log_cleared", "Windows Security Audit Log Cleared"),
        104: ("windows_log_cleared", "Windows System Event Log Cleared"),
        1116: ("windows_defender_threat", "Windows Defender Threat Detected"),
        1117: ("windows_defender_action", "Windows Defender Action Taken on Malware"),
        4104: ("powershell_script_block", "PowerShell Script Block Execution")
    }

    SYSMON_EVENT_IDS = frozenset({1, 3, 7, 8, 10, 11, 12, 13, 22, 25})

    SUSPICIOUS_COMMAND_TOKENS = (
        "-enc", "-encodedcommand", "powershell", "certutil", "mshta", "vssadmin",
        "mimikatz", "netsh advfirewall", "downloadstring", "downloadfile",
        "invoke-expression", "-w hidden", "-windowstyle hidden", "wscript",
        "cscript", "rundll32", "regsvr32", "bitsadmin", "sekurlsa",
        "msbuild", "wmic", "shadowcopy", "set-mppreference"
    )
    SUSPICIOUS_DNS_INDICATORS = (
        "dynu.net", "duckdns.org", "no-ip.", "ngrok.io", "hopto.org",
        "zapto.org", "bounceme.net", "c2", "beacon", "tunnel"
    )
    UNTRUSTED_PATHS = ("\\users\\public\\", "\\appdata\\local\\temp\\", "\\programdata\\")
    HIGH_RISK_REMOTE_PORTS = (4444, 1337, 5985, 6667)

    # "Label: value" lines of a rendered event message -> EventData field names
    MESSAGE_FIELDS = {
        "Image": "Image", "New Process Name": "Image", "CommandLine": "CommandLine",
        "Process Command Line": "CommandLine", "ParentImage": "ParentImage",
        "Creator Process Name": "ParentImage", "TargetObject": "TargetObject",
        "TargetFilename": "TargetFilename", "SourceImage": "SourceImage",
        "TargetImage": "TargetImage", "GrantedAccess": "GrantedAccess",
        "QueryName": "QueryName", "DestinationIp": "DestinationIp",
        "DestinationPort": "DestinationPort", "SourceIp": "SourceIp",
        "Source Port": "SourcePort", "SourcePort": "SourcePort", "IpPort": "SourcePort",
        "Logon Type": "LogonType", "LogonType": "LogonType",
        "Service Name": "ServiceName", "Service File Name": "ImagePath", "Task Name": "TaskName",
    }

    def parse(self, content: str) -> List[Dict[str, Any]]:
        content = content.strip()
        if not content:
            return []

        # Try JSON first
        if content.startswith("[") or content.startswith("{"):
            events = [self.parse_record(item) for item in load_json_records(content)]
            events = [ev for ev in events if ev]
            if events:
                return events

        # Try XML next
        if "<event" in content[:4096].lower():
            try:
                events = self._parse_xml(content)
                if events:
                    return events
            except Exception as e:
                logger.debug(f"XML parsing attempt failed: {e}")

        # Fallback to Text / Key-Value dump
        return self._parse_text(content)

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    @staticmethod
    def _flatten(item: Dict[str, Any]) -> Dict[str, Any]:
        """Normalizes evtx_dump ({"Event": {...}}) and Winlogbeat ({"winlog": {...}}) layouts."""
        def text(value: Any) -> Any:
            if isinstance(value, dict):
                attrs = value.get("#attributes") if isinstance(value.get("#attributes"), dict) else value
                return value.get("#text") or attrs.get("Name") or attrs.get("SystemTime")
            return value

        event = item.get("Event")
        if isinstance(event, dict) and isinstance(event.get("System"), dict):
            system = event["System"]
            return {
                "EventID": text(system.get("EventID")),
                "Provider": text(system.get("Provider")),
                "Channel": system.get("Channel"),
                "TimeCreated": text(system.get("TimeCreated")),
                "EventData": event.get("EventData") or event.get("UserData"),
            }

        winlog = item.get("winlog")
        if isinstance(winlog, dict):
            return {
                "EventID": winlog.get("event_id"),
                "Provider": winlog.get("provider_name"),
                "Channel": winlog.get("channel"),
                "TimeCreated": item.get("@timestamp"),
                "EventData": winlog.get("event_data"),
                "Message": item.get("message"),
            }
        return item

    def parse_record(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Converts one JSON event record, or returns None if it carries no usable event ID."""
        flat = self._flatten(item)
        raw_id = next((flat[k] for k in ("Id", "EventID", "EventId", "id", "event_id") if flat.get(k)), None)
        try:
            event_id = int(raw_id)
        except (ValueError, TypeError):
            return None

        origin = []
        for key in ("Provider_Name", "ProviderName", "Provider", "Channel", "LogName"):
            value = flat.get(key)
            if isinstance(value, dict):
                value = value.get("Name")
            if value:
                origin.append(str(value))

        data = dict(flat)
        if isinstance(flat.get("EventData"), dict):
            data.update(flat["EventData"])
        aliases = {
            "source_ip": "SourceIp", "destination_ip": "DestinationIp", "DestinationAddress": "DestinationIp",
            "source_port": "SourcePort", "destination_port": "DestinationPort",
        }
        for alias, field in aliases.items():
            if data.get(alias) and not data.get(field):
                data[field] = data[alias]
        if data.get("username") and not data.get("User"):
            data["User"] = data["username"]

        msg = flat.get("Message") or flat.get("message") or flat.get("description")
        msg = msg if isinstance(msg, str) else None
        return self._build_event(
            event_id=event_id,
            origin=" ".join(origin),
            timestamp=flat.get("TimeCreated") or flat.get("TimeGenerated") or flat.get("timestamp"),
            data=data,
            msg=msg,
            raw_log=msg or json.dumps(item)
        )

    # ------------------------------------------------------------------
    # XML
    # ------------------------------------------------------------------

    def _parse_xml(self, content: str) -> List[Dict[str, Any]]:
        clean_content = re.sub(r"\sxmlns(?::\w+)?=(?:\"[^\"]+\"|'[^']+')", "", content.strip())
        try:
            root = ET.fromstring(clean_content)
        except ET.ParseError:
            # wevtutil writes consecutive <Event> elements without a root element
            body = re.sub(r"<\?xml[^>]*\?>", "", clean_content)
            try:
                root = ET.fromstring(f"<Events>{body}</Events>")
            except Exception:
                return []

        def child(node, tag):
            if node is None:
                return None
            return next((c for c in node if isinstance(c.tag, str) and c.tag.lower() == tag), None)

        events = []
        for node in root.iter():
            if not isinstance(node.tag, str) or node.tag.lower() != "event":
                continue
            try:
                system = child(node, "system")
                id_el = child(system, "eventid")
                if id_el is None or not id_el.text:
                    continue

                provider_el = child(system, "provider")
                channel_el = child(system, "channel")
                time_el = child(system, "timecreated")
                rendering = child(node, "renderinginfo")
                message_el = child(rendering, "message")

                data = {}
                event_data = child(node, "eventdata")
                if event_data is not None:
                    for d in event_data:
                        if d.attrib.get("Name"):
                            data[d.attrib["Name"]] = d.text or ""

                origin = [
                    provider_el.attrib.get("Name", "") if provider_el is not None else "",
                    (channel_el.text or "") if channel_el is not None else ""
                ]
                events.append(self._build_event(
                    event_id=int(id_el.text),
                    origin=" ".join(o for o in origin if o),
                    timestamp=time_el.attrib.get("SystemTime") if time_el is not None else None,
                    data=data,
                    msg=message_el.text if message_el is not None else None,
                    raw_log=ET.tostring(node, encoding="utf-8").decode("utf-8", errors="replace")
                ))
            except Exception as e:
                logger.debug(f"Failed parsing XML event node: {e}")

        return events

    # ------------------------------------------------------------------
    # Text
    # ------------------------------------------------------------------

    def _parse_text(self, content: str) -> List[Dict[str, Any]]:
        events = []
        # Split by "Event ID:" or "Log Name:" blocks
        blocks = re.split(r"(?:\r?\n){2,}(?=\s*(?:Log Name:|Event ID:|Event\[))", content)

        for block in blocks:
            id_m = re.search(r"Event\s*ID\s*:\s*(\d+)", block, re.IGNORECASE)
            if not id_m:
                continue
            date_m = re.search(r"^\s*Date\s*:\s*([^\r\n]+)", block, re.IGNORECASE | re.MULTILINE)
            origin = re.findall(r"^\s*(?:Log Name|Source)\s*:[ \t]*(\S[^\r\n]*)", block, re.IGNORECASE | re.MULTILINE)
            event = self._build_event(
                event_id=int(id_m.group(1)),
                origin=" ".join(origin),
                timestamp=date_m.group(1) if date_m else None,
                data={},
                msg=block,
                raw_log=block,
                use_message_as_title=False
            )
            events.append(event)

        return events

    # ------------------------------------------------------------------
    # Shared event construction
    # ------------------------------------------------------------------

    @classmethod
    def _fields_from_message(cls, msg: str) -> Dict[str, str]:
        """Reads the 'Label: value' lines of a rendered event message."""
        fields: Dict[str, str] = {}
        for line in msg.splitlines():
            label, sep, value = line.strip().partition(":")
            target = cls.MESSAGE_FIELDS.get(label.strip()) if sep else None
            value = value.strip()
            if target and value and value != "-":
                fields.setdefault(target, value)
        return fields

    @staticmethod
    def _username_from_message(msg: str) -> Optional[str]:
        """
        Security messages list the reporting subject first and the affected account last,
        so the last real account name is the one the event is about.
        """
        names = re.findall(r"(?:Account Name|Target User Name|User Name|User):[ \t]*([^\s]+)", msg, re.IGNORECASE)
        names = [n.rstrip(".,;") for n in names]
        names = [n for n in names if n and n.upper() not in ("-", "SYSTEM", "N/A")]
        return names[-1] if names else None

    @staticmethod
    def _clean_ip(value: Any) -> Optional[str]:
        ip = str(value or "").strip()
        if ip.lower().startswith("::ffff:"):
            ip = ip[7:]
        return None if ip in ("", "-", "::1", "127.0.0.1") else ip

    @staticmethod
    def _to_int(value: Any) -> Optional[int]:
        return int(value) if value and str(value).isdigit() else None

    @staticmethod
    def _first(data: Dict[str, Any], *keys: str) -> Optional[Any]:
        """First value that is present and not the '-' placeholder used by Windows."""
        return next((data[k] for k in keys if data.get(k) and str(data[k]).strip() != "-"), None)

    def _build_event(
        self,
        event_id: int,
        origin: str,
        timestamp: Any,
        data: Dict[str, Any],
        msg: Optional[str],
        raw_log: str,
        use_message_as_title: bool = True
    ) -> Dict[str, Any]:
        """Classifies one event and builds the parsed record. Shared by JSON, XML and text input."""
        if msg:
            data = {**self._fields_from_message(msg), **{k: v for k, v in data.items() if v}}

        if origin:
            is_sysmon = "sysmon" in origin.lower()
        else:
            is_sysmon = event_id in self.SYSMON_EVENT_IDS

        event_type, default_desc = self.EVENT_ID_MAP.get(
            event_id, ("windows_event", f"Windows Event ID {event_id}")
        )
        if event_id in self.SYSMON_EVENT_IDS and not is_sysmon:
            event_type, default_desc = "windows_event", f"Windows Event ID {event_id} ({origin})"

        src_ip = self._clean_ip(self._first(data, "IpAddress", "SourceNetworkAddress", "SourceIp"))
        dst_ip = self._first(data, "DestinationIp")
        dst_port = self._to_int(data.get("DestinationPort"))
        username = self._first(data, "TargetUserName", "AccountName", "SubjectUserName", "User")
        if event_id in (4728, 4732):
            # TargetUserName is the group here; the affected account is the member
            username = self._first(data, "MemberName", "SubjectUserName", "TargetUserName")
        logon_type = data.get("LogonType")

        image = self._first(data, "Image", "NewProcessName", "ProcessName")
        cmdline = self._first(data, "CommandLine", "ProcessCommandLine")
        parent_image = self._first(data, "ParentImage", "ParentProcessName")
        target_obj = self._first(data, "TargetObject", "TargetFilename", "TargetImage")
        query_name = data.get("QueryName")

        if msg:
            if not logon_type:
                lt_m = re.search(r"(?:Logon Type|LogonType):\s*(\d+)", msg, re.IGNORECASE)
                logon_type = lt_m.group(1) if lt_m else None
            if not src_ip:
                ip_m = re.search(
                    r"(?:Source Network Address|IP Address|Workstation IP|Client IP|SourceIp):\s*([0-9a-fA-F\.\:]+)",
                    msg, re.IGNORECASE
                )
                src_ip = self._clean_ip(ip_m.group(1).rstrip(".")) if ip_m else None
            if not username:
                username = self._username_from_message(msg)

        # Behavioural classification
        if event_id == 4688 or (is_sysmon and event_id == 1):
            cmd_check = f"{cmdline or ''} {image or ''}".lower()
            if any(t in cmd_check for t in self.SUSPICIOUS_COMMAND_TOKENS):
                event_type = "windows_suspicious_process" if event_id == 4688 else "sysmon_suspicious_process"
        elif is_sysmon and event_id == 3:
            img_lower = str(image or "").lower()
            is_untrusted_loc = any(p in img_lower for p in self.UNTRUSTED_PATHS)
            is_masquerade = "svchost" in img_lower and "system32" not in img_lower
            if (
                dst_port in self.HIGH_RISK_REMOTE_PORTS
                or (is_untrusted_loc and dst_port not in (80, 443))
                or is_masquerade
            ):
                event_type = "sysmon_suspicious_network"
        elif is_sysmon and event_id == 22:
            if any(ind in str(query_name or "").lower() for ind in self.SUSPICIOUS_DNS_INDICATORS):
                event_type = "sysmon_suspicious_dns"

        # Build clean, informative description
        first_line = msg.strip().split("\n")[0].strip() if msg and use_message_as_title else ""
        title = first_line or default_desc
        prefix = f"[Sysmon Event {event_id}]" if is_sysmon else f"[Event {event_id}]"

        if event_id == 4688 or (is_sysmon and event_id == 1):
            description = f"{prefix} Process Created: {image or 'Unknown'}"
            if cmdline:
                description += f" - CommandLine: {cmdline}"
            if parent_image:
                description += f" (Parent: {parent_image})"
            if username and not is_sysmon:
                description += f" (User: {username})"
        elif is_sysmon and event_id == 3:
            description = f"{prefix} Network Connection: {image or 'Process'} -> {dst_ip or 'Remote'}:{dst_port or 'Port'}"
        elif is_sysmon and event_id == 10:
            description = (
                f"{prefix} Process Access: {data.get('SourceImage', 'Unknown')} accessed {target_obj or 'Target'} "
                f"(GrantedAccess: {data.get('GrantedAccess') or 'Unknown'})"
            )
        elif is_sysmon and event_id == 11:
            description = f"{prefix} File Created: {target_obj or 'File'} by {image or 'Process'}"
        elif is_sysmon and event_id == 13:
            description = f"{prefix} Registry Value Set: {target_obj or 'Key'} by {image or 'Process'}"
        elif is_sysmon and event_id == 22:
            description = f"{prefix} DNS Query: {query_name or 'Domain'} by {image or 'Process'}"
        elif is_sysmon:
            description = f"{prefix} {title}"
        elif event_id == 4624 and str(logon_type) in ("2", "7", "11"):
            description = f"{prefix} Windows Interactive Console Logon (User: {username or 'Unknown'}, LogonType: {logon_type})"
        else:
            description = f"{prefix} {title}"
            if event_id == 7045 and data.get("ServiceName") and str(data["ServiceName"]) not in title:
                description += f" (Service: {data['ServiceName']})"
            if event_id in (1116, 1117) and data.get("Threat Name") and str(data["Threat Name"]) not in title:
                description += f": {data['Threat Name']}"
            if event_id == 4698 and data.get("TaskName") and str(data["TaskName"]) not in title:
                description += f" (Task: {data['TaskName']})"
            if username:
                description += f" (User: {username})"
            if src_ip:
                description += f" from {src_ip}"

        return {
            "source_type": "Sysmon" if is_sysmon else "Windows_Event",
            "timestamp": self._parse_timestamp(timestamp),
            "event_type": event_type,
            "description": description,
            "event_id": event_id,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": self._to_int(self._first(data, "IpPort", "SourcePort")),
            "destination_port": dst_port,
            "username": username,
            "raw_log": raw_log
        }

    def _parse_timestamp(self, ts_val: Any) -> str:
        return to_iso_or_original(ts_val)
