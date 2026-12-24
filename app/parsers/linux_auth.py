import re
import logging
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.timestamps import to_iso_or_original

logger = logging.getLogger(__name__)

_PREFIX = (
    r"^(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+"
)
# OpenSSH 9.8+ logs authentication from the "sshd-session" helper process
_SSHD = _PREFIX + r"sshd(?:-session)?\[\d+\]:\s+"
_FROM = r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"


class LinuxAuthParser(BaseParser):
    """
    Parser for Linux authentication logs (/var/log/auth.log or /var/log/secure).
    Extracts SSH failed/accepted logins, invalid users, and sudo execution, including
    rsyslog's compressed "message repeated N times" form.
    """

    # Regex patterns for SSH authentication events
    SSH_FAILED_PATTERN = re.compile(
        _SSHD + r"Failed\s+(?:password|keyboard-interactive/pam)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S*)\s+" + _FROM
    )
    SSH_INVALID_USER_PATTERN = re.compile(_SSHD + r"Invalid\s+user\s+(?P<user>\S*?)\s*" + _FROM)
    SSH_ACCEPTED_PATTERN = re.compile(_SSHD + r"Accepted\s+(?P<auth_type>\S+)\s+for\s+(?P<user>\S+)\s+" + _FROM)
    SUDO_CMD_PATTERN = re.compile(
        _PREFIX + r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.*)"
    )
    REPEATED_PATTERN = re.compile(r"message repeated (?P<count>\d+) times:\s*\[\s*(?P<msg>.*?)\s*\]\s*$")

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = []
        for raw_line in (content or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue

            repeat_count = 1
            expanded = line
            repeated = self.REPEATED_PATTERN.search(line)
            if repeated:
                repeat_count = max(1, int(repeated.group("count")))
                expanded = line[:repeated.start()] + repeated.group("msg")

            event = self._parse_line(expanded)
            if event:
                event["raw_log"] = line
                event["repeat_count"] = repeat_count
                events.append(event)
        return events

    def _parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        m = self.SSH_FAILED_PATTERN.search(line)
        if m:
            return self._ssh_event(
                m, "ssh_authentication_failure",
                f"Failed SSH password for user '{m.group('user')}' from {m.group('ip')}"
            )

        m = self.SSH_INVALID_USER_PATTERN.search(line)
        if m:
            return self._ssh_event(
                m, "ssh_invalid_user",
                f"Failed SSH login attempt with invalid username '{m.group('user')}' from {m.group('ip')}"
            )

        m = self.SSH_ACCEPTED_PATTERN.search(line)
        if m:
            return self._ssh_event(
                m, "ssh_login_successful",
                f"Accepted SSH login ({m.group('auth_type')}) for user '{m.group('user')}' from {m.group('ip')}"
            )

        m = self.SUDO_CMD_PATTERN.search(line)
        if m:
            return {
                "source_type": "Linux_Auth",
                "timestamp": self._parse_timestamp(m.group("ts")),
                "event_type": "sudo_command_execution",
                "description": f"User '{m.group('user')}' executed privileged command: {m.group('cmd')}",
                "source_ip": None,
                "destination_ip": None,
                "username": m.group("user"),
            }
        return None

    def _ssh_event(self, m: re.Match, event_type: str, description: str) -> Dict[str, Any]:
        return {
            "source_type": "Linux_Auth",
            "timestamp": self._parse_timestamp(m.group("ts")),
            "event_type": event_type,
            "description": description,
            "source_ip": m.group("ip"),
            "destination_ip": None,
            "source_port": int(m.group("port")),
            "username": m.group("user") or None,
        }

    def _parse_timestamp(self, ts_str: str) -> str:
        """Standardize syslog or ISO timestamp to ISO 8601 string."""
        return to_iso_or_original(ts_str)
