import re
import urllib.parse
import logging
from typing import List, Dict, Any, Optional
from app.parsers.base import BaseParser
from app.parsers.timestamps import to_iso_or_original

logger = logging.getLogger(__name__)

class WebAccessParser(BaseParser):
    """
    Parser for Web Server Access Logs (Apache, Nginx, IIS).
    Supports NCSA Common Log Format (CLF) and Combined Log Format:
      IP - - [DD/Mon/YYYY:HH:MM:SS +ZZZZ] "METHOD /path HTTP/1.1" STATUS BYTES "REFERER" "USER_AGENT"
    and the W3C Extended Log Format written by IIS (columns taken from the #Fields header).
    
    Detects real-world web application attack patterns:
      - SQL Injection (UNION SELECT, OR 1=1, benchmark, sleep)
      - Cross-Site Scripting (XSS) (<script>, javascript:, onerror=)
      - Directory Traversal / LFI (../../, /etc/passwd, win.ini, ..%2f)
      - Web Shell probing (cmd.php, c99.php, eval-stdin, /actuator)
      - Automated Security Scanners (sqlmap, nikto, dirbuster, masscan)
    """

    LOG_PATTERN = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>.+?)(?:\s+HTTP/\d(?:\.\d)?)?"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    )

    # Attack Detection Signatures. SQL keywords must appear in SQL syntax: hyphens, comments
    # or the word "select" on their own are normal in URLs and search terms.
    SQLI_PATTERN = re.compile(
        r"(?:\bunion\s+(?:all\s+|distinct\s+)?select\b"
        r"|\bselect\s+(?:\*|[\w.]+\s*,|[\w.@]+\s*\(|[\w.]+\s+from\s+\w+\s*(?:--|;|\bwhere\b|\blimit\b|$|&))"
        r"|\b(?:or|and)\s+['\"(]*\d+['\")]*\s*=\s*['\"(]*\d+"
        r"|['\"]\s*(?:or|and)\s+['\"]"
        r"|;\s*(?:drop|insert|update|delete|alter|exec)\b"
        r"|=[^&]*['\"\d)]\s*--\s*(?:$|&)"
        r"|'\s*(?:--|#|;)"
        r"|\bwaitfor\s+delay\b|\binformation_schema\b|\bxp_cmdshell\b"
        r"|\b(?:benchmark|sleep|pg_sleep|extractvalue|updatexml|group_concat)\s*\("
        r"|\b(?:char|concat)\s*\(\s*(?:\d|0x))",
        re.IGNORECASE
    )
    SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)

    XSS_PATTERN = re.compile(
        r"(?:<script|script>|javascript:|onerror\s*=|onload\s*=|alert\s*\(|document\.cookie|<img\s+src=|<svg\s+onload=)",
        re.IGNORECASE
    )

    TRAVERSAL_PATTERN = re.compile(
        r"(?:\.\./|\.\.\\|\.\.%2f|\.\.%5c|/etc/passwd|/etc/shadow|/windows/win\.ini|/boot\.ini|/proc/self/)",
        re.IGNORECASE
    )

    SHELL_PATTERN = re.compile(
        r"(?:shell\.php|c99\.php|r57\.php|cmd\.(?:php|jsp|asp)|eval-stdin\.php|\.env\b|actuator/gateway|boaform|solr/admin)",
        re.IGNORECASE
    )

    SCANNER_AGENTS = [
        "sqlmap", "nikto", "acunetix", "nessus", "nmap", "dirbuster", "gobuster",
        "wpscan", "masscan", "zgrab", "nuclei", "metasploit", "hydra"
    ]

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = []
        w3c_fields: List[str] = []

        for raw_line in (content or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#"):
                if line.lower().startswith("#fields:"):
                    w3c_fields = line.split(":", 1)[1].lower().split()
                continue

            request = self._read_w3c(line, w3c_fields) if w3c_fields else self._read_clf(line)
            event = self._analyze(request, line) if request else None
            if event:
                events.append(event)

        return events

    def _read_clf(self, line: str) -> Optional[Dict[str, Any]]:
        m = self.LOG_PATTERN.search(line)
        if not m:
            return None
        return {
            "ip": m.group("ip"),
            "timestamp": m.group("ts"),
            "method": m.group("method"),
            "uri": m.group("uri"),
            "status": int(m.group("status")),
            "user_agent": m.group("user_agent") or "",
            "username": m.group("user"),
        }

    def _read_w3c(self, line: str, fields: List[str]) -> Optional[Dict[str, Any]]:
        values = line.split()
        if len(values) != len(fields):
            return None
        row = {k: (None if v == "-" else v) for k, v in zip(fields, values)}
        uri = row.get("cs-uri-stem")
        if not uri:
            return None
        if row.get("cs-uri-query"):
            uri = f"{uri}?{row['cs-uri-query']}"
        status = row.get("sc-status") or ""
        return {
            "ip": row.get("c-ip"),
            "timestamp": f"{row.get('date') or ''} {row.get('time') or ''}".strip(),
            "method": row.get("cs-method") or "GET",
            "uri": uri,
            "status": int(status) if status.isdigit() else 0,
            "user_agent": (row.get("cs(user-agent)") or "").replace("+", " "),
            "username": row.get("cs-username"),
            "destination_ip": row.get("s-ip"),
            "destination_port": row.get("s-port"),
        }

    def _analyze(self, request: Dict[str, Any], line: str) -> Optional[Dict[str, Any]]:
        """Returns an alert when the request matches an attack pattern, otherwise None."""
        raw_uri = request["uri"]
        decoded_uri = urllib.parse.unquote(raw_uri)
        # '+' encodes a space in query strings; a second pass exposes double encoding
        fully_decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(raw_uri))
        candidates = (decoded_uri, fully_decoded)

        def matches(pattern: re.Pattern) -> bool:
            return any(pattern.search(c) for c in candidates)

        method = request["method"]
        status_code = request["status"]
        agent = request["user_agent"].lower()

        if matches(self.SQLI_PATTERN) or self.SQLI_PATTERN.search(self.SQL_COMMENT.sub(" ", fully_decoded)):
            attack = "web_sql_injection"
            description = f"SQL Injection probe detected in HTTP {method} request: '{decoded_uri[:80]}'"
        elif matches(self.XSS_PATTERN):
            attack = "web_xss_attempt"
            description = f"Cross-Site Scripting (XSS) payload in HTTP {method} request: '{decoded_uri[:80]}'"
        elif matches(self.TRAVERSAL_PATTERN):
            attack = "web_path_traversal"
            description = f"Directory Traversal / LFI probe detected in path: '{decoded_uri[:80]}'"
        elif matches(self.SHELL_PATTERN):
            attack = "web_shell_probe"
            description = f"Web Shell / Vulnerable Endpoint probe for: '{decoded_uri[:80]}'"
        elif any(scanner in agent for scanner in self.SCANNER_AGENTS):
            scanner_name = next(s for s in self.SCANNER_AGENTS if s in agent)
            attack = "web_scanner_activity"
            description = f"Automated vulnerability scanner '{scanner_name}' detected targeting '{decoded_uri[:60]}'"
        elif status_code in (401, 403) and any(
            kw in decoded_uri.lower() for kw in (".git", "admin", "backup", "config", "phpmyadmin", ".env")
        ):
            attack = "web_reconnaissance"
            description = f"HTTP {status_code} Access Denied to sensitive resource: '{decoded_uri[:70]}'"
        else:
            return None

        username = request.get("username")
        port = request.get("destination_port")
        return {
            "source_type": "Web_Access",
            "timestamp": self._parse_timestamp(request["timestamp"]),
            "event_type": attack,
            "description": description,
            "source_ip": request["ip"],
            "destination_ip": request.get("destination_ip"),
            "source_port": None,
            # Common/combined logs do not record the server port
            "destination_port": int(port) if port and port.isdigit() else None,
            "username": None if username == "-" else username,
            "raw_log": line
        }

    def _parse_timestamp(self, ts_str: str) -> str:
        """Parses web server timestamp like '10/Oct/2026:13:55:36 +0000'."""
        return to_iso_or_original(ts_str)
