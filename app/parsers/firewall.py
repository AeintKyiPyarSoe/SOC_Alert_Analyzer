import re
import logging
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.timestamps import to_iso_or_original

logger = logging.getLogger(__name__)


class FirewallParser(BaseParser):
    """
    Parser for Firewall and Packet Filter Logs.
    Supports:
      - Linux iptables / ufw syslog (e.g. '[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=1234 DPT=80')
      - Windows Firewall log (pfirewall.log format: '2026-09-10 14:00:00 DROP TCP 192.168.1.50 192.168.1.10 54120 445 ...')
      - pfSense / OPNsense filterlog format

    Permitted traffic (ALLOW / ACCEPT / AUDIT / pass) is not an alert and is skipped.
    """

    TIMESTAMP_PATTERN = re.compile(
        r"^(?:<\d+>\d?\s*)?(?P<ts>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}|"
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)"
    )

    # Linux netfilter LOG target. "prefix" is the administrator-defined --log-prefix
    IPTABLES_PATTERN = re.compile(
        r"(?P<prefix>.*?)\bIN=\S*\s.*?SRC=(?P<src>[0-9a-fA-F\.\:]+)\s+DST=(?P<dst>[0-9a-fA-F\.\:]+).*?"
        r"PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+))?(?:.*?DPT=(?P<dpt>\d+))?",
        re.IGNORECASE
    )
    BLOCK_ACTION = re.compile(r"(?<![A-Za-z])(?:BLOCK|DROP|REJECT|DENY)(?:ED|PED|IED)?(?![A-Za-z])", re.IGNORECASE)
    ALLOW_ACTION = re.compile(r"(?<![A-Za-z])(?:ALLOW|ACCEPT|AUDIT|PERMIT|PASS)(?:ED|TED)?(?![A-Za-z])", re.IGNORECASE)

    # Windows Firewall (pfirewall.log) pattern
    # Format: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
    WIN_FIREWALL_PATTERN = re.compile(
        r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<action>[A-Z][A-Z\-]+)\s+(?P<proto>\w+)\s+"
        r"(?P<src>[0-9a-fA-F\.\:]+)\s+(?P<dst>[0-9a-fA-F\.\:]+)\s+(?P<spt>\d+|-)\s+(?P<dpt>\d+|-)(?P<rest>.*)$",
        re.IGNORECASE
    )

    FILTERLOG_PATTERN = re.compile(r"filterlog(?:\[\d+\])?:?\s*(?:\d+\s+-\s+(?:\[[^\]]*\]|-)\s+)?(?P<csv>[^\s,]*,.*)$")

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = []
        for raw_line in (content or "").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            event = self._parse_windows(line)
            if event is None and "filterlog" in line:
                event = self._parse_filterlog(line)
            elif event is None and "SRC=" in line:
                event = self._parse_iptables(line)
            if event:
                events.append(event)
        return events

    @staticmethod
    def _port(value: Optional[str]) -> Optional[int]:
        return int(value) if value and value.isdigit() else None

    def _event(self, line, timestamp, event_type, description, src, dst, spt, dpt) -> Dict[str, Any]:
        return {
            "source_type": "Firewall",
            "timestamp": timestamp,
            "event_type": event_type,
            "description": description,
            "source_ip": src,
            "destination_ip": dst,
            "source_port": spt,
            "destination_port": dpt,
            "username": None,
            "raw_log": line
        }

    def _line_timestamp(self, line: str) -> str:
        m = self.TIMESTAMP_PATTERN.match(line)
        return self._parse_syslog_ts(m.group("ts")) if m else ""

    def _parse_windows(self, line: str) -> Optional[Dict[str, Any]]:
        m = self.WIN_FIREWALL_PATTERN.match(line)
        if not m or m.group("action").upper() != "DROP":
            return None
        direction = "outbound" if m.group("rest").rstrip().upper().endswith("SEND") else "inbound"
        dpt = self._port(m.group("dpt"))
        if dpt is None:
            detail = f"{m.group('proto')} traffic from {m.group('src')} to {m.group('dst')}"
        elif direction == "outbound":
            detail = f"{m.group('proto')} connection from {m.group('src')} to {m.group('dst')} port {dpt}"
        else:
            detail = f"{m.group('proto')} connection from {m.group('src')} to port {dpt}"
        return self._event(
            line, self._parse_iso(f"{m.group('date')} {m.group('time')}"), "firewall_blocked_traffic",
            f"Windows Firewall dropped {direction} {detail}",
            m.group("src"), m.group("dst"), self._port(m.group("spt")), dpt
        )

    def _parse_iptables(self, line: str) -> Optional[Dict[str, Any]]:
        m = self.IPTABLES_PATTERN.search(line)
        if not m:
            return None
        # Ignore the hostname: only the text written by the kernel carries the action
        prefix = m.group("prefix").rpartition("kernel:")[2]
        dpt = self._port(m.group("dpt"))
        target = f"packet from {m.group('src')} targeting port {dpt or 'unknown'} ({m.group('proto')})"

        if self.BLOCK_ACTION.search(prefix):
            event_type, description = "firewall_blocked_traffic", f"Firewall blocked {target}"
        elif self.ALLOW_ACTION.search(prefix):
            return None
        else:
            # LOG rule without an action in its prefix: do not claim that it was blocked
            event_type, description = "network_anomaly", f"Firewall logged {target}; action not recorded"
        return self._event(
            line, self._line_timestamp(line), event_type, description,
            m.group("src"), m.group("dst"), self._port(m.group("spt")), dpt
        )

    def _parse_filterlog(self, line: str) -> Optional[Dict[str, Any]]:
        """pfSense / OPNsense: rule,sub,anchor,tracker,iface,reason,action,direction,ipversion,..."""
        m = self.FILTERLOG_PATTERN.search(line)
        if not m:
            return None
        f = [part.strip() for part in m.group("csv").split(",")]
        if len(f) < 17 or f[6].lower() not in ("block", "reject"):
            return None
        if f[8] == "4" and len(f) >= 20:
            proto, src, dst, ports = f[16], f[18], f[19], f[20:22]
        elif f[8] == "6":
            proto, src, dst, ports = f[12], f[15], f[16], f[17:19]
        else:
            return None
        has_ports = proto.lower() in ("tcp", "udp") and len(ports) == 2
        spt, dpt = (self._port(ports[0]), self._port(ports[1])) if has_ports else (None, None)
        direction = "outbound" if f[7].lower() == "out" else "inbound"
        return self._event(
            line, self._line_timestamp(line), "firewall_blocked_traffic",
            f"Firewall blocked {direction} packet from {src} targeting port {dpt or 'unknown'} ({proto.upper()}) on {f[4]}",
            src, dst, spt, dpt
        )

    def _parse_iso(self, ts_str: str) -> str:
        return to_iso_or_original(ts_str)

    def _parse_syslog_ts(self, ts_str: str) -> str:
        return to_iso_or_original(ts_str)
