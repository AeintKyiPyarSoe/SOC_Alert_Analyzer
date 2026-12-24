import hashlib
import os
import time
import threading
import socket
import logging
import platform
import subprocess
import uuid
import re
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional, Set

import psutil
from sqlalchemy.orm import Session

from app.config import settings
from app.database.connection import SessionLocal
from app.models.alert import Alert
from app.models.incident import Incident, IncidentAlert
from app.security.normalizer import AlertNormalizer
from app.security.correlator import IncidentCorrelator
from app.security.ingestion import AlertIngestor
from app.security.stats import dashboard_stats
from app.security import windows_firewall
from app.security.stream import stream_manager
from app.security.ip_utils import IPClassifier

logger = logging.getLogger(__name__)

class HostSecuritySensor:
    """
    Real-World Native Host Security Sensor & Behavioral EDR-Lite Monitor.
    Runs locally on the host computer (Windows / Linux / macOS) to collect
    live security telemetry, detect suspicious process behavior and parent-child
    execution anomalies, inspect network listeners, audit firewall posture,
    and correlate host events directly to MITRE ATT&CK techniques.
    """

    # Insecure or high-risk listening ports
    HIGH_RISK_PORTS = {
        21: ("FTP", "Unencrypted File Transfer Protocol service exposed"),
        23: ("Telnet", "Insecure unencrypted remote management Telnet exposed"),
        4444: ("Metasploit Default", "High-risk default Metasploit/Cobalt Strike listener port"),
        1337: ("Backdoor/Elite", "Known default hacker backdoor listening port"),
        5985: ("WinRM HTTP", "Windows Remote Management unencrypted HTTP listener"),
        3389: ("RDP", "Remote Desktop Protocol listener exposed on wildcard interface"),
        445: ("SMB", "Server Message Block exposed to external interface"),
        8080: ("HTTP Proxy/Dev", "Unauthenticated development web server listening on all interfaces"),
        6667: ("IRC", "IRC protocol port commonly associated with botnets")
    }

    # Offensive / Security tool binary names (word boundary / exact match)
    OFFENSIVE_BINARIES: Set[str] = {
        "mimikatz.exe", "mimikatz", "chisel.exe", "chisel", "nmap.exe", "nmap",
        "masscan.exe", "masscan", "hydra.exe", "hydra", "socat", "responder.py",
        "bloodhound.exe", "bloodhound", "hashcat.exe", "hashcat", "cain.exe", "cain",
        "psexec.exe", "psexec", "xmrig.exe", "xmrig"
    }

    # High-risk parent-child execution chains
    OFFICE_PARENTS: Set[str] = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
    WEB_PARENTS: Set[str] = {"w3wp.exe", "nginx.exe", "nginx", "httpd.exe", "httpd", "apache2"}
    SCRIPT_CHILDREN: Set[str] = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "sh", "bash"}

    # LOLBin behavioral indicators
    RANSOMWARE_DEFENSE_EVASION = [
        "vssadmin delete shadows", "wmic shadowcopy delete", "wbadmin delete catalog"
    ]
    CREDENTIAL_DUMPING_PATTERNS = [
        ("procdump lsass", re.compile(r"\bprocdump(?:64)?a?\b.*\blsass\b")),
        # rundll32 separates the DLL and its export with a comma, a space, or both; #24 is MiniDump
        ("comsvcs.dll minidump", re.compile(r"\bcomsvcs(?:\.dll)?[\"']?[\s,]+(?:minidump|#\+?0*24)\b")),
        ("sekurlsa", re.compile(r"\bsekurlsa\b")),
    ]
    DISCOVERY_BURST_COMMANDS = [
        "whoami /priv", "net localgroup administrators", "quser", "ipconfig /all"
    ]

    # Process masquerading targets
    SYSTEM32_NAMES: Set[str] = {"svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "services.exe"}

    # Windows events collected during full audits. The Security log is only readable by administrators.
    EVENT_LOG_QUERIES = (
        ("System", (104, 7045)),
        ("Security", (1102, 4625, 4698, 4720, 4728, 4732)),
        ("Microsoft-Windows-Windows Defender/Operational", (1116, 1117)),
    )
    MAX_EVENTS_PER_LOG = 50

    # Configurable process suppressions (e.g. approved maintenance scripts, backup agents)
    PROCESS_SUPPRESSIONS: Set[str] = set()

    @staticmethod
    def normalize_path(path: str) -> str:
        """Normalizes Windows device prefixes, slashes, and casing for consistent threat analysis."""
        if not path:
            return ""
        cleaned = re.sub(r"^\\\?\?\\|^\\\\?\\", "", path)
        return os.path.normcase(os.path.normpath(cleaned)).lower()

    def __init__(self):
        self.os_type = platform.system()  # 'Windows', 'Linux', 'Darwin'
        self.hostname = platform.node()
        self.seen_signatures: Dict[str, datetime] = {}
        self.last_log_poll_time = datetime.now(timezone.utc) - timedelta(minutes=15)
        self.security_log_accessible: Optional[bool] = None
        # Per-thread record of what the running audit has marked as seen
        self._run = threading.local()
        try:
            self.known_pids: Set[int] = set(psutil.pids())
        except Exception:
            self.known_pids = set()
        self.known_startup_files: Set[str] = self._get_startup_files()
        self._worker_lock = threading.Lock()
        self._active_workers: int = 0
        self._active_automatic_workers: int = 0
        self._active_manual_workers: int = 0
        self.scan_generation: int = 0
        self._cancel_event = threading.Event()

    @property
    def scan_in_progress(self) -> bool:
        with self._worker_lock:
            return self._active_workers > 0

    @property
    def auto_scan_in_progress(self) -> bool:
        with self._worker_lock:
            return self._active_automatic_workers > 0

    @property
    def manual_scan_in_progress(self) -> bool:
        with self._worker_lock:
            return self._active_manual_workers > 0

    def request_cancellation(self) -> int:
        """Signals active and pending automatic audits to cancel immediately and increments scan generation."""
        self._cancel_event.set()
        with self._worker_lock:
            self.scan_generation += 1
            return self.scan_generation

    def reset_cancellation(self) -> None:
        """Clears the cancellation signal for subsequent audit cycles."""
        self._cancel_event.clear()

    def is_scan_cancelled(self, generation: Optional[int] = None, is_manual: bool = False) -> bool:
        """
        Check if cancellation was requested. Manual scans remain independent of automatic scan cancellation.
        """
        if is_manual:
            return False
        if self._cancel_event.is_set():
            return True
        if generation is not None and generation != self.scan_generation:
            return True
        try:
            from app.security.stream import stream_manager
            if not stream_manager.host_monitoring_active:
                return True
        except Exception:
            pass
        return False

    async def wait_quiescence(self, timeout: float = 5.0, wait_for_manual: bool = False) -> bool:
        """
        Asynchronously awaits completion of any running automatic scan worker (or all workers if wait_for_manual=True).
        Returns True if quiescent within timeout, False if timed out.
        """
        import asyncio
        start_t = time.time()
        while True:
            with self._worker_lock:
                active = self._active_workers if wait_for_manual else self._active_automatic_workers
            if active == 0:
                return True
            if time.time() - start_t > timeout:
                logger.warning(f"Host sensor wait_quiescence timed out after {timeout}s (active workers: {active}).")
                return False
            await asyncio.sleep(0.05)

    def wait_quiescence_sync(self, timeout: float = 5.0, wait_for_manual: bool = False) -> bool:
        """Synchronously awaits completion of scan workers."""
        start_t = time.time()
        while True:
            with self._worker_lock:
                active = self._active_workers if wait_for_manual else self._active_automatic_workers
            if active == 0:
                return True
            if time.time() - start_t > timeout:
                return False
            time.sleep(0.05)

    def _is_signature_seen_recent(self, sig: str, max_age_seconds: Optional[int] = None) -> bool:
        """
        Check if signature was seen within recent sliding window, automatically
        pruning stale entries to prevent unbounded memory growth and handle recurrences.
        """
        now = datetime.now(timezone.utc)
        # Report a continuing condition slightly before the alert deduplication window ends. With
        # equal windows it would arrive just too late and create a new alert every few minutes.
        window = max_age_seconds if max_age_seconds is not None else settings.DEDUP_WINDOW_SECONDS * 0.8

        # Periodic pruning if signature cache grows
        if len(self.seen_signatures) > 3000:
            cutoff = now - timedelta(seconds=window)
            self.seen_signatures = {k: v for k, v in self.seen_signatures.items() if v >= cutoff}

        last_seen = self.seen_signatures.get(sig)
        if last_seen and (now - last_seen).total_seconds() < window:
            return True

        marked = getattr(self._run, "marked", None)
        if marked is not None:
            marked.append((sig, last_seen))
        self.seen_signatures[sig] = now
        return False

    def _get_startup_files(self) -> Set[str]:
        """Returns set of file paths currently in Windows Startup folders."""
        files = set()
        if self.os_type == "Windows":
            paths = []
            appdata = os.environ.get("APPDATA")
            if appdata:
                paths.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
            progdata = os.environ.get("PROGRAMDATA")
            if progdata:
                paths.append(os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
            for p in paths:
                if os.path.exists(p):
                    try:
                        for entry in os.listdir(p):
                            files.add(os.path.join(p, entry).lower())
                    except Exception:
                        pass
        return files

    def audit_startup_folder(self) -> List[Dict[str, Any]]:
        """Detects new files dropped into Windows Startup folder (Persistence - MITRE T1547.001)."""
        events = []
        if self.os_type != "Windows":
            return events

        current = self._get_startup_files()
        new_files = current - self.known_startup_files
        self.known_startup_files = current

        for f in new_files:
            sig = f"startup_{f}"
            if not self._is_signature_seen_recent(sig):
                fname = os.path.basename(f)
                events.append({
                    "source_type": "Host_Security_Sensor",
                    "telemetry_origin": "HOST_TELEMETRY",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event_type": "persistence_startup_created",
                    "mitre_technique": "T1547.001",
                    "description": f"Persistence threat: New startup item added: '{fname}' in Windows Startup directory",
                    "source_ip": "127.0.0.1",
                    "destination_ip": None,
                    "raw_log": f"New startup item path: {f}"
                })
        return events

    def _analyze_single_process(self, p: psutil.Process) -> List[Dict[str, Any]]:
        """Applies behavioral detection heuristics to a running process instance."""
        events = []
        try:
            pid = p.pid
            create_time = 0
            try:
                create_time = int(p.create_time())
            except Exception:
                pass
            name = (p.name() or '').lower()
            exe = self.normalize_path(p.exe() or '')
            cmdline_list = p.cmdline() or []
            cmdline = " ".join(cmdline_list).lower()
            username = p.username()

            # Check process suppressions
            if name in self.PROCESS_SUPPRESSIONS or exe in self.PROCESS_SUPPRESSIONS:
                return []

            # Retrieve parent process information for tree analysis
            parent_name = ""
            try:
                parent = p.parent()
                if parent:
                    parent_name = (parent.name() or '').lower()
            except Exception:
                pass

            # 1. Behavioral: Malicious Parent-Child Chains
            if parent_name in self.WEB_PARENTS and name in self.SCRIPT_CHILDREN:
                sig = f"webshell_{parent_name}_{name}_{pid}_{create_time}"
                if not self._is_signature_seen_recent(sig):
                    events.append({
                        "source_type": "Host_Process_Sensor",
                        "telemetry_origin": "HOST_TELEMETRY",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "web_shell_probe",
                        "mitre_technique": "T1505.003",
                        "description": f"Web Shell Execution: Web server '{parent_name}' spawned command interpreter '{name}' (PID: {pid})",
                        "source_ip": "127.0.0.1",
                        "destination_ip": None,
                        "username": username,
                        "raw_log": f"Parent: {parent_name} | PID: {pid} | Exe: {exe} | Cmd: {cmdline}"
                    })

            if parent_name in self.OFFICE_PARENTS and name in self.SCRIPT_CHILDREN:
                sig = f"maldoc_{parent_name}_{name}_{pid}_{create_time}"
                if not self._is_signature_seen_recent(sig):
                    events.append({
                        "source_type": "Host_Process_Sensor",
                        "telemetry_origin": "HOST_TELEMETRY",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "windows_suspicious_process",
                        "mitre_technique": "T1204.002",
                        "description": f"Malicious Document Execution: Office application '{parent_name}' spawned script host '{name}' (PID: {pid})",
                        "source_ip": "127.0.0.1",
                        "destination_ip": None,
                        "username": username,
                        "raw_log": f"Parent: {parent_name} | PID: {pid} | Exe: {exe} | Cmd: {cmdline}"
                    })

            # 2. Exact match on known offensive security tools
            if name in self.OFFENSIVE_BINARIES:
                sig = f"tool_{name}_{pid}_{create_time}"
                if not self._is_signature_seen_recent(sig):
                    events.append({
                        "source_type": "Host_Process_Sensor",
                        "telemetry_origin": "HOST_TELEMETRY",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "suspicious_process",
                        "mitre_technique": "T1059",
                        "description": f"Known offensive security tool executed: '{name}' (PID: {pid}) from '{exe}'",
                        "source_ip": "127.0.0.1",
                        "destination_ip": None,
                        "username": username,
                        "raw_log": f"PID: {pid} | Exe: {exe} | Cmd: {cmdline}"
                    })

            # 3. Behavioral LOLBins: Weighted PowerShell & script indicator evaluation
            if "powershell" in name or "pwsh" in name:
                lolbin_weight = 0
                if any(enc in cmdline for enc in ["-enc", "-encodedcommand"]):
                    lolbin_weight += 3
                if any(byp in cmdline for byp in ["bypass", "unrestricted"]):
                    lolbin_weight += 2
                if any(hid in cmdline for hid in ["-w hidden", "windowstyle hidden", "-nop"]):
                    lolbin_weight += 2
                if any(cradle in cmdline for cradle in ["downloadstring", "downloadfile", "iex", "invoke-expression", "net.webclient"]):
                    lolbin_weight += 3

                if lolbin_weight >= 3:
                    sig = f"ps_behavioral_{pid}_{create_time}"
                    if not self._is_signature_seen_recent(sig):
                        events.append({
                            "source_type": "Host_Process_Sensor",
                            "telemetry_origin": "HOST_TELEMETRY",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "powershell_script_block",
                            "mitre_technique": "T1059.001",
                            "description": f"Suspicious PowerShell execution: encoded or hidden cradle payload in PID {pid}",
                            "source_ip": "127.0.0.1",
                            "destination_ip": None,
                            "username": username,
                            "raw_log": f"PID: {pid} | Cmd: {cmdline}"
                        })

            # 4. Behavioral: Ransomware Shadow Copy Deletion (T1490)
            cleaned_cmd = cmdline.replace(".exe", "")
            for kw in self.RANSOMWARE_DEFENSE_EVASION:
                if kw in cleaned_cmd:
                    sig = f"ransom_cmd_{kw}_{pid}_{create_time}"
                    if not self._is_signature_seen_recent(sig):
                        events.append({
                            "source_type": "Host_Process_Sensor",
                            "telemetry_origin": "HOST_TELEMETRY",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "inhibit_system_recovery",
                            "mitre_technique": "T1490",
                            "description": f"Inhibit System Recovery: Attempt to purge backup/shadow copies: '{kw}' (PID: {pid})",
                            "source_ip": "127.0.0.1",
                            "destination_ip": None,
                            "username": username,
                            "raw_log": f"PID: {pid} | Cmd: {cmdline}"
                        })

            # 5. Process Masquerading check
            if name in self.SYSTEM32_NAMES:
                if exe and "system32" not in exe and "syswow64" not in exe:
                    sig = f"masq_{name}_{pid}_{create_time}"
                    if not self._is_signature_seen_recent(sig):
                        events.append({
                            "source_type": "Host_Process_Sensor",
                            "telemetry_origin": "HOST_TELEMETRY",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "masqueraded_process",
                            "mitre_technique": "T1036.005",
                            "description": f"Process masquerading detected: System binary '{name}' running outside System32: '{exe}'",
                            "source_ip": "127.0.0.1",
                            "destination_ip": None,
                            "username": username,
                            "raw_log": f"PID: {pid} | Exe: {exe}"
                        })

            # 6. Executables running out of temporary writable directories
            if exe and any(tmp in exe for tmp in ["\\temp\\", "/tmp/", "\\appdata\\local\\temp", "/dev/shm"]):  # nosec B108
                if not any(ign in name for ign in ["update", "installer", "setup", "edge", "chrome", "code"]):
                    sig = f"tmp_exe_{pid}_{create_time}"
                    if not self._is_signature_seen_recent(sig):
                        events.append({
                            "source_type": "Host_Process_Sensor",
                            "telemetry_origin": "HOST_TELEMETRY",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "suspicious_process",
                            "mitre_technique": "T1036",
                            "description": f"Executable executing from temporary folder: '{name}' (Path: '{exe}', PID: {pid})",
                            "source_ip": "127.0.0.1",
                            "destination_ip": None,
                            "username": username,
                            "raw_log": f"PID: {pid} | Exe: {exe}"
                        })

            # 7. Behavioral: Memory / Credential Dumping Commands (T1003)
            for cred_pattern, cred_regex in self.CREDENTIAL_DUMPING_PATTERNS:
                if cred_regex.search(cmdline) or cred_regex.search(cleaned_cmd):
                    sig = f"cred_dump_{cred_pattern}_{pid}_{create_time}"
                    if not self._is_signature_seen_recent(sig):
                        events.append({
                            "source_type": "Host_Process_Sensor",
                            "telemetry_origin": "HOST_TELEMETRY",
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "windows_suspicious_process",
                            "mitre_technique": "T1003",
                            "description": f"Credential Access: Memory dumping activity matching '{cred_pattern}' (PID: {pid})",
                            "source_ip": "127.0.0.1",
                            "destination_ip": None,
                            "username": username,
                            "raw_log": f"PID: {pid} | Cmd: {cmdline}"
                        })

            # 8. LOLBins: Ingress Tool Transfer via certutil (T1105)
            if "certutil" in name and ("-urlcache" in cmdline or "-split" in cmdline):
                sig = f"certutil_download_{pid}_{create_time}"
                if not self._is_signature_seen_recent(sig):
                    events.append({
                        "source_type": "Host_Process_Sensor",
                        "telemetry_origin": "HOST_TELEMETRY",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "suspicious_command",
                        "mitre_technique": "T1105",
                        "description": f"Ingress Tool Transfer: certutil downloading remote payload (PID: {pid})",
                        "source_ip": "127.0.0.1",
                        "destination_ip": None,
                        "username": username,
                        "raw_log": f"PID: {pid} | Cmd: {cmdline}"
                    })

            # 9. Defense Evasion: Impair Defenses via netsh firewall disable (T1562.001)
            if "netsh" in name and "advfirewall" in cmdline and "state off" in cmdline:
                sig = f"netsh_fw_off_{pid}_{create_time}"
                if not self._is_signature_seen_recent(sig):
                    events.append({
                        "source_type": "Host_Process_Sensor",
                        "telemetry_origin": "HOST_TELEMETRY",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "host_firewall_disabled",
                        "mitre_technique": "T1562.001",
                        "description": f"Impair Defenses: Disabling host firewall via netsh (PID: {pid})",
                        "source_ip": "127.0.0.1",
                        "destination_ip": None,
                        "username": username,
                        "raw_log": f"PID: {pid} | Cmd: {cmdline}"
                    })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        except Exception as e:
            logger.debug(f"Error analyzing process: {e}")

        return events

    def audit_new_processes(self) -> List[Dict[str, Any]]:
        """Fast differential process check - only analyzes newly launched PIDs."""
        try:
            current_pids = set(psutil.pids())
        except Exception:
            return []

        new_pids = current_pids - self.known_pids
        self.known_pids = current_pids

        if not new_pids:
            return []

        events = []
        for pid in new_pids:
            try:
                p = psutil.Process(pid)
                events.extend(self._analyze_single_process(p))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                pass
        return events

    def audit_processes(self) -> List[Dict[str, Any]]:
        """Scans all running host processes for behavioral indicators and execution paths."""
        events = []
        for p in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'username']):
            try:
                events.extend(self._analyze_single_process(p))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as e:
                logger.debug(f"Error auditing process list: {e}")
        return events

    def get_host_info(self) -> Dict[str, Any]:
        """Returns hardware and OS posture of the current machine."""
        cpu = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()
        
        local_ips = []
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if a.family == socket.AF_INET and not a.address.startswith("127."):
                        local_ips.append(a.address)
        except Exception:
            pass

        return {
            "os": f"{self.os_type} {platform.release()}",
            "hostname": self.hostname,
            "architecture": platform.machine(),
            "cpu_usage_percent": cpu,
            "memory_usage_percent": mem.percent,
            "local_ips": local_ips,
            "process_count": len(psutil.pids()),
            "monitoring_active": stream_manager.host_monitoring_active,
            "security_log_accessible": self.security_log_accessible
        }

    def is_firewall_enabled(self) -> Optional[bool]:
        """Returns True if the host firewall is enabled, False if any profile is disabled, None if indeterminate."""
        if self.os_type == "Windows":
            states = windows_firewall.profile_states()
            if any(state is False for state in states.values()):
                return False
            if any(state is True for state in states.values()):
                return True
        elif self.os_type == "Linux":
            out = self._ufw_status()
            if "status: active" in out:
                return True
            if "status: inactive" in out:
                return False
        return None

    @staticmethod
    def _ufw_status() -> str:
        try:
            res = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=3)
            return (res.stdout or "").lower()
        except Exception as e:
            logger.debug(f"ufw status not available: {e}")
            return ""

    def inspect_port_firewall_rule(self, port: int, protocol: str = "TCP", exe: Optional[str] = None) -> Dict[str, Any]:
        """
        Inspects local host firewall rules for the designated port and protocol.
        Returns rule_status and confidence. rule_status is one of:
          - FILTERED_RULE_FOUND: an active rule blocks the port
          - ALLOW_RULE_FOUND: an active rule (or an allow-by-default policy) opens the port
          - DEFAULT_BLOCK: no rule matches and the firewall blocks unmatched inbound traffic
          - UNKNOWN: rules could not be read
        """
        if self.os_type == "Windows":
            result = windows_firewall.inspect_port(port, protocol, exe)
            if result == "BLOCK":
                return {"rule_status": "FILTERED_RULE_FOUND", "confidence": "HIGH", "detail": f"An active firewall rule blocks port {port}."}
            if result in ("ALLOW", "DEFAULT_ALLOW"):
                return {"rule_status": "ALLOW_RULE_FOUND", "confidence": "HIGH", "detail": f"The firewall allows inbound traffic to port {port}."}
            if result == "DEFAULT_BLOCK":
                return {"rule_status": "DEFAULT_BLOCK", "confidence": "HIGH", "detail": f"No rule opens port {port}; unmatched inbound traffic is blocked."}
        elif self.os_type == "Linux":
            try:
                res = subprocess.run(["iptables", "-L", "INPUT", "-n"], capture_output=True, text=True, timeout=2)
                for line in (res.stdout or "").splitlines():
                    # Rules are evaluated in order: the first match decides
                    if re.search(rf"\bdpts?:{port}\b", line) and protocol.lower() in line.lower():
                        action = line.split()[0].upper()
                        if action in ("DROP", "REJECT"):
                            return {"rule_status": "FILTERED_RULE_FOUND", "confidence": "HIGH", "detail": f"iptables blocks port {port}."}
                        if action == "ACCEPT":
                            return {"rule_status": "ALLOW_RULE_FOUND", "confidence": "HIGH", "detail": f"iptables accepts port {port}."}
            except Exception as e:
                logger.debug(f"iptables rules not available: {e}")

        return {"rule_status": "UNKNOWN", "confidence": "LOW", "detail": "Specific firewall rule not found or indeterminate; relying on global firewall posture."}

    def assess_socket_reachability(self, ip: str, port: int, exe: Optional[str] = None) -> Dict[str, Any]:
        """
        Distinguishes listening socket binding from confirmed network reachability.
        Evaluates interface assignments, routability, and firewall posture passively.
        Never executes active external network scans.
        """
        ip_clean = (ip or "").strip()
        is_loopback = ip_clean in ("127.0.0.1", "::1", "localhost")
        is_wildcard = ip_clean in ("0.0.0.0", "::", "")  # nosec B104

        # Discover active, UP host network interfaces
        active_interfaces: List[str] = []
        has_public_ip = False
        has_lan_ip = False

        try:
            stats = psutil.net_if_stats()
            addrs = psutil.net_if_addrs()
            for iface, addr_list in addrs.items():
                iface_stat = stats.get(iface)
                if iface_stat and not iface_stat.isup:
                    continue
                for a in addr_list:
                    if a.family in (socket.AF_INET, getattr(socket, "AF_INET6", -1)):
                        addr_str = str(a.address).split("%")[0]
                        if not addr_str.startswith("127.") and addr_str not in ("::1", "localhost"):
                            active_interfaces.append(addr_str)
                            if IPClassifier.is_public_ip(addr_str):
                                has_public_ip = True
                            else:
                                has_lan_ip = True
        except Exception:
            pass

        # Inspect firewall posture & specific rule status
        fw_active = self.is_firewall_enabled()
        rule_info = self.inspect_port_firewall_rule(port, exe=exe)
        fw_rule_status = rule_info.get("rule_status", "UNKNOWN")

        if fw_active is False:
            fw_mitigation = "UNFILTERED_EXPOSED"
            fw_confidence = "HIGH"
        elif fw_active is True:
            if fw_rule_status == "ALLOW_RULE_FOUND":
                fw_mitigation = "ALLOWED_BY_RULE"
                fw_confidence = "HIGH"
            elif fw_rule_status in ("FILTERED_RULE_FOUND", "DEFAULT_BLOCK"):
                fw_mitigation = "FILTERED"
                fw_confidence = "HIGH"
            else:
                fw_mitigation = "FILTERED"  # Default global inbound filtering policy
                fw_confidence = "MEDIUM"
        else:
            fw_mitigation = "UNKNOWN"
            fw_confidence = "LOW"

        reachability_type = "INFERRED_PASSIVE"
        defensive_rec = f"Audit listening process and restrict binding to loopback (127.0.0.1) if network access is not required."

        if is_loopback:
            reachability = "LOOPBACK_ONLY"
            exposure_tier = "LOW"
            confidence = "HIGH"
            summary = f"Socket bound strictly to loopback ({ip_clean}:{port}). Inaccessible to external or local network hosts."
            defensive_rec = "No network action required; socket is isolated to local host."
        elif is_wildcard:
            if has_public_ip:
                reachability = "INTERNET_EXPOSED"
                exposure_tier = "CRITICAL" if fw_mitigation != "FILTERED" else "HIGH"
                confidence = "MEDIUM"
                summary = f"Socket bound to wildcard ({ip_clean}:{port}) with potential public interface exposure ({active_interfaces}). Inferred reachability (passive); Firewall: {fw_mitigation}."
                defensive_rec = f"Verify whether port {port} must be exposed. Apply perimeter/host firewall block rules or bind strictly to a private management interface."
            elif has_lan_ip:
                reachability = "LAN_ACCESSIBLE"
                exposure_tier = "HIGH" if fw_mitigation != "FILTERED" else "MEDIUM"
                confidence = "HIGH" if fw_confidence != "LOW" else "MEDIUM"
                summary = f"Socket bound to wildcard ({ip_clean}:{port}) accessible to local subnet via {active_interfaces}. Firewall: {fw_mitigation}."
                defensive_rec = f"Restrict port {port} access to authorized administrative subnets via local firewall rule."
            else:
                reachability = "HOST_ISOLATED"
                exposure_tier = "LOW"
                confidence = "HIGH"
                summary = f"Socket bound to wildcard ({ip_clean}:{port}) but no active non-loopback network interfaces detected."
                defensive_rec = "No immediate network risk detected; host has no active network adapters."
        else:
            if IPClassifier.is_public_ip(ip_clean):
                reachability = "INTERNET_EXPOSED"
                exposure_tier = "CRITICAL" if fw_mitigation != "FILTERED" else "HIGH"
                confidence = "MEDIUM"
                summary = f"Socket bound directly to public IP ({ip_clean}:{port}). Potential internet-routable reachability (passive assessment). Firewall: {fw_mitigation}."
                defensive_rec = f"Ensure perimeter firewalls and local rules explicitly restrict port {port} to authorized source IPs."
            elif not is_loopback:
                reachability = "LAN_ACCESSIBLE"
                exposure_tier = "HIGH" if fw_mitigation != "FILTERED" else "MEDIUM"
                confidence = "HIGH" if fw_confidence != "LOW" else "MEDIUM"
                summary = f"Socket bound to local subnet IP ({ip_clean}:{port}). Reachable within private LAN. Firewall: {fw_mitigation}."
                defensive_rec = f"Ensure port {port} traffic is restricted to trusted internal workstations."
            else:
                reachability = "LOOPBACK_ONLY"
                exposure_tier = "LOW"
                confidence = "HIGH"
                summary = f"Socket bound to {ip_clean}:{port} (Loopback only)."

        if port == 445:
            defensive_rec = "SMB port 445 exposure posture: restrict to dedicated domain controller / file server roles; block TCP 445 at perimeter and inter-subnet firewalls to prevent lateral movement (T1021.002)."

        return {
            "binding": ip_clean or "0.0.0.0",  # nosec B104
            "port": port,
            "binding_type": "LOOPBACK" if is_loopback else ("WILDCARD" if is_wildcard else "SPECIFIC_INTERFACE"),
            "reachability": reachability,
            "reachability_type": reachability_type,
            "exposure_tier": exposure_tier,
            "confidence": confidence,
            "firewall_mitigation": fw_mitigation,
            "firewall_rule_status": fw_rule_status,
            "active_interfaces": active_interfaces,
            "has_public_reachability": (reachability == "INTERNET_EXPOSED"),
            "defensive_recommendation": defensive_rec,
            "summary": summary
        }

    def audit_network_sockets(self) -> List[Dict[str, Any]]:
        """Audits host network sockets for exposed high-risk listening ports and suspicious outbound connections."""
        events = []
        try:
            connections = psutil.net_connections(kind='inet')
        except Exception as e:
            logger.debug(f"Could not retrieve network connections: {e}")
            return events

        for conn in connections:
            try:
                if conn.status == "LISTEN":
                    laddr = conn.laddr
                    port = laddr.port
                    ip = laddr.ip

                    if ip in ("0.0.0.0", "::", "") and port in self.HIGH_RISK_PORTS:  # nosec B104
                        service_name, reason = self.HIGH_RISK_PORTS[port]

                        proc_name = "Unknown"
                        proc_exe = None
                        if conn.pid:
                            try:
                                proc = psutil.Process(conn.pid)
                                proc_name = proc.name()
                                proc_exe = proc.exe() or None
                            except Exception:
                                if proc_name == "Unknown":
                                    proc_name = "Unknown (Inaccessible)"
                        else:
                            proc_name = "System / Inaccessible"

                        # Context filter: Allowlist developer runtime processes listening on dev ports
                        proc_lower = proc_name.lower()
                        if port in (8080, 8000) and any(d in proc_lower for d in ["python", "uvicorn", "code", "node"]):
                            continue

                        sig = f"listen_{port}_{conn.pid}"
                        if not self._is_signature_seen_recent(sig):
                            reach = self.assess_socket_reachability(ip, port, exe=proc_exe)
                            reach_reach = reach.get("reachability", "UNKNOWN")
                            reach_tier = reach.get("exposure_tier", "LOW")
                            reach_fw = reach.get("firewall_mitigation", "UNKNOWN")
                            reach_conf = reach.get("confidence", "MEDIUM")
                            reach_type = reach.get("reachability_type", "INFERRED_PASSIVE")
                            reach_rec = reach.get("defensive_recommendation", "Audit socket exposure and bind to localhost if external access is not required.")
                            reach_summary = reach.get("summary", "")

                            events.append({
                                "source_type": "Host_Network_Sensor",
                                "telemetry_origin": "HOST_TELEMETRY",
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "event_type": "insecure_listening_port",
                                "mitre_technique": None,  # Passive posture finding; not adversary discovery
                                "description": f"Host Listener Posture: {service_name} on {ip}:{port} [{reach_reach}] (Exposure: {reach_tier}, FW: {reach_fw}, Conf: {reach_conf}) by process '{proc_name}' (PID: {conn.pid})",
                                "source_ip": "0.0.0.0",  # nosec: B104
                                "destination_ip": None,
                                "source_port": port,
                                "destination_port": None,
                                "username": None,
                                "reachability": reach_reach,
                                "reachability_type": reach_type,
                                "exposure_tier": reach_tier,
                                "confidence": reach_conf,
                                "firewall_mitigation": reach_fw,
                                "defensive_recommendation": reach_rec,
                                "raw_log": f"Status: LISTEN | LocalAddr: {ip}:{port} | Process: {proc_name} (PID {conn.pid}) | Reachability: {reach_reach} | ReachabilityType: {reach_type} | Exposure: {reach_tier} | FW: {reach_fw} | Confidence: {reach_conf} | Detail: {reach_summary} | Reason: {reason} | Guidance: {reach_rec}"
                            })

                elif conn.status == "ESTABLISHED" and conn.raddr:
                    r_ip = conn.raddr.ip
                    r_port = conn.raddr.port

                    # Evaluate remote IP using IPClassifier: only flag true public remote connections
                    if IPClassifier.is_public_ip(r_ip):
                        if r_port in (4444, 1337, 6667, 9001, 8888):
                            sig = f"outbound_{r_ip}_{r_port}_{conn.pid}"
                            if not self._is_signature_seen_recent(sig):
                                proc_name = "Unknown"
                                if conn.pid:
                                    try:
                                        proc_name = psutil.Process(conn.pid).name()
                                    except Exception:
                                        pass
                                events.append({
                                    "source_type": "Host_Network_Sensor",
                                    "telemetry_origin": "HOST_TELEMETRY",
                                    "timestamp": datetime.now(timezone.utc).isoformat(),
                                    "event_type": "suspicious_outbound_connection",
                                    "mitre_technique": "T1071",
                                    "description": f"Suspicious outbound connection to external IP {r_ip}:{r_port} from process '{proc_name}' (PID: {conn.pid})",
                                    "source_ip": "127.0.0.1",
                                    "destination_ip": r_ip,
                                    "source_port": conn.laddr.port,
                                    "destination_port": r_port,
                                    "username": None,
                                    "raw_log": f"Status: ESTABLISHED | Remote: {r_ip}:{r_port} | Process: {proc_name}"
                                })

            except Exception as e:
                logger.debug(f"Error checking connection: {e}")

        return events

    def audit_firewall_posture(self) -> List[Dict[str, Any]]:
        """Audits host firewall status on Windows or Linux."""
        description = raw_log = None
        if self.os_type == "Windows":
            states = windows_firewall.profile_states()
            disabled = [name for name, state in states.items() if state is False]
            if disabled:
                description = (
                    f"Windows Defender Firewall is disabled on one or more profiles ({', '.join(disabled)}), "
                    f"exposing device network ports."
                )
                raw_log = " | ".join(
                    f"{name} profile: {'UNKNOWN' if state is None else 'ON' if state else 'OFF'}"
                    for name, state in states.items()
                )
        elif self.os_type == "Linux":
            raw_log = self._ufw_status()
            if "status: inactive" in raw_log:
                description = "Linux UFW firewall is currently inactive."

        if not description or self._is_signature_seen_recent(f"firewall_off_{description}"):
            return []
        return [{
            "source_type": "Host_Security_Posture",
            "telemetry_origin": "HOST_TELEMETRY",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "host_firewall_disabled",
            "mitre_technique": "T1562.004",
            "description": description,
            "source_ip": "127.0.0.1",
            "destination_ip": None,
            "raw_log": raw_log
        }]

    def _event_log_command(self, since: datetime) -> str:
        """
        Builds the PowerShell query. Events are exported as XML because their field names,
        unlike the rendered message, do not depend on the display language of Windows.
        """
        queries = "; ".join(
            f"@{{LogName='{log}';Id={','.join(str(i) for i in ids)}}}" for log, ids in self.EVENT_LOG_QUERIES
        )
        return (
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            f"$since=[datetime]::Parse('{since.isoformat()}').ToLocalTime(); "
            f"foreach($q in @({queries})) {{ $q.StartTime=$since; "
            f"try {{ Get-WinEvent -FilterHashtable $q -MaxEvents {self.MAX_EVENTS_PER_LOG} -ErrorAction Stop | "
            "ForEach-Object { $_.ToXml() } } catch {} }; "
            # Without administrator rights Get-WinEvent reports "no events found" for the Security log
            # instead of an access error, so open the log once to find out whether it is readable
            "try { (New-Object Diagnostics.Eventing.Reader.EventLogReader('Security')).Dispose(); "
            "'<!-- readable:Security -->' } catch {}"
        )

    def audit_event_logs(self) -> List[Dict[str, Any]]:
        """Collects security-relevant Windows events recorded since the previous poll."""
        if self.os_type != "Windows":
            return []

        poll_started = datetime.now(timezone.utc)
        # Overlap the previous poll: events can become readable slightly after their timestamp
        since = self.last_log_poll_time - timedelta(seconds=30)
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", self._event_log_command(since)],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
        except Exception as e:
            # The poll time is not advanced, so the next audit covers this period again
            logger.debug(f"Event log check failed: {e}")
            return []

        out = (res.stdout or "").strip()
        accessible = "readable:Security" in out
        if self.security_log_accessible is None and not accessible:
            logger.info("Windows Security log is not readable without administrator rights; failed logons are not monitored.")
        self.security_log_accessible = accessible

        from app.parsers.windows_event import WindowsEventParser
        events = []
        for ev in WindowsEventParser().parse(re.sub(r"<!--.*?-->", "", out)):
            fingerprint = hashlib.sha256(str(ev.get("raw_log")).encode("utf-8", "replace")).hexdigest()
            if self._is_signature_seen_recent(f"winevent_{fingerprint}", max_age_seconds=3600):
                continue
            ev["telemetry_origin"] = "HOST_TELEMETRY"
            # A restart reads the last minutes again: do not count stored events twice
            ev["replayed_source"] = True
            events.append(ev)
        self.last_log_poll_time = poll_started
        return events

    @staticmethod
    def affected_incidents(db: Session, alerts: List[Alert]) -> List[Incident]:
        """Incidents that contain at least one of the given alerts."""
        ids = [a.id for a in alerts]
        if not ids:
            return []
        return (
            db.query(Incident)
            .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
            .filter(IncidentAlert.alert_id.in_(ids))
            .distinct()
            .all()
        )

    def _discard_run(self, db: Session) -> List[Alert]:
        """
        Rolls back a cancelled audit and forgets what it marked as seen. Otherwise the findings
        would neither be stored now nor be reported by the next audit.
        """
        db.rollback()
        for sig, previous in reversed(getattr(self._run, "marked", None) or []):
            if previous is None:
                self.seen_signatures.pop(sig, None)
            else:
                self.seen_signatures[sig] = previous
        baseline = getattr(self._run, "baseline", None)
        if baseline:
            self.known_pids, self.known_startup_files, self.last_log_poll_time = baseline
        self._run.marked = self._run.baseline = None
        return []

    def _ingest_events(self, raw_events: List[Dict[str, Any]], db: Session, check_active: bool = False, generation: Optional[int] = None) -> List[Alert]:
        """Deduplicates, normalizes, persists security alerts, and triggers correlation."""
        current_gen = generation if generation is not None else self.scan_generation

        def cancelled() -> bool:
            return check_active and self.is_scan_cancelled(current_gen)

        ingestor = AlertIngestor(db, default_origin="HOST_TELEMETRY")
        for raw in raw_events:
            if cancelled():
                return self._discard_run(db)
            ingestor.add(raw)

        if cancelled():
            logger.info("Host monitoring was paused or cancelled during audit; discarding in-flight findings and rolling back.")
            return self._discard_run(db)

        if raw_events:
            # Correlate alerts in the same transaction
            ingestor.correlate()
            if cancelled():
                logger.info("Host monitoring was paused or cancelled before commit; rolling back alerts and incidents.")
                return self._discard_run(db)
            db.commit()

        return ingestor.created

    def _run_audits(self, audits: List[str], db: Session, check_active: bool, generation: Optional[int]) -> List[Alert]:
        """Runs the named audit methods in order, stopping as soon as an automatic scan is cancelled."""
        current_gen = generation if generation is not None else self.scan_generation
        is_manual = not check_active
        if self.is_scan_cancelled(current_gen, is_manual=is_manual):
            db.rollback()
            return []

        with self._worker_lock:
            self._active_workers += 1
            if check_active:
                self._active_automatic_workers += 1
            else:
                self._active_manual_workers += 1

        self._run.marked = []
        self._run.baseline = (self.known_pids, self.known_startup_files, self.last_log_poll_time)
        try:
            raw_events: List[Dict[str, Any]] = []
            for name in audits:
                raw_events.extend(getattr(self, name)())
                if self.is_scan_cancelled(current_gen, is_manual=is_manual):
                    return self._discard_run(db)
            return self._ingest_events(raw_events, db, check_active=check_active, generation=current_gen)
        except Exception:
            self._discard_run(db)
            raise
        finally:
            self._run.marked = self._run.baseline = None
            with self._worker_lock:
                self._active_workers = max(0, self._active_workers - 1)
                if check_active:
                    self._active_automatic_workers = max(0, self._active_automatic_workers - 1)
                else:
                    self._active_manual_workers = max(0, self._active_manual_workers - 1)

    def run_fast_audit(self, db: Session, check_active: bool = False, generation: Optional[int] = None) -> List[Alert]:
        """Runs fast, sub-second differential checks on new processes, active sockets, and startup folder."""
        return self._run_audits(
            ["audit_new_processes", "audit_network_sockets", "audit_startup_folder"],
            db, check_active, generation
        )

    def run_full_audit(self, db: Session, check_active: bool = False, generation: Optional[int] = None) -> List[Alert]:
        """Runs all live host security audits, normalizes findings, commits to DB, and correlates."""
        return self._run_audits(
            ["audit_processes", "audit_network_sockets", "audit_startup_folder", "audit_firewall_posture", "audit_event_logs"],
            db, check_active, generation
        )

    def run_test_drill(self, db: Session) -> Dict[str, Any]:
        """
        Executes a controlled evaluation drill for testing alert pipelines and triage playbooks.
        Clearly marked as a [TEST DRILL] with telemetry_origin='SECURITY_DRILL'.
        """
        drill_scenarios = [
            {
                "source_type": "Host_Security_Sensor",
                "telemetry_origin": "SECURITY_DRILL",
                "event_type": "insecure_listening_port",
                "mitre_technique": "T1046",
                "description": "[TEST DRILL] Open Insecure Port: Test listener opened on 0.0.0.0:4444 (Simulated Remote Handler)",
                # Drill event mock address
                "source_ip": "0.0.0.0",  # nosec: B104
                "destination_ip": "127.0.0.1",
                "source_port": 4444,
                "destination_port": None,
                "username": "tester",
                "raw_log": "DRILL EVENT: Manual SOC evaluation trigger for port exposure validation."
            },
            {
                "source_type": "Host_Process_Sensor",
                "telemetry_origin": "SECURITY_DRILL",
                "event_type": "suspicious_command",
                "mitre_technique": "T1059.001",
                "description": "[TEST DRILL] LOLBin Execution: powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA (Base64 drill script)",
                "source_ip": "127.0.0.1",
                "destination_ip": None,
                "source_port": None,
                "destination_port": None,
                "username": "tester",
                "raw_log": "DRILL EVENT: Manual SOC evaluation trigger for encoded command execution."
            },
            {
                "source_type": "Windows_Event",
                "telemetry_origin": "SECURITY_DRILL",
                "event_type": "windows_failed_logon",
                "mitre_technique": "T1110",
                "description": "[TEST DRILL] Event ID 4625: Repeated failed logons for user 'admin' from 192.168.1.180",
                "source_ip": "192.168.1.180",
                "destination_ip": "127.0.0.1",
                "source_port": 58921,
                "destination_port": 3389,
                "username": "admin",
                "raw_log": "DRILL EVENT: Simulated Windows brute force logon attempt."
            }
        ]

        import random
        chosen = random.choice(drill_scenarios).copy()
        chosen["timestamp"] = datetime.now(timezone.utc).isoformat()

        norm = AlertNormalizer.normalize(chosen)
        alert = Alert(id=uuid.uuid4(), occurrence_count=1, first_seen=norm["timestamp"], last_seen=norm["timestamp"], **norm)
        db.add(alert)
        db.commit()

        incidents = IncidentCorrelator.correlate_alerts(db)

        return {
            "status": "success",
            "message": f"Generated security test drill: {alert.description}",
            "alert": {
                "id": str(alert.id),
                "event_type": alert.event_type,
                "description": alert.description,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "telemetry_origin": alert.telemetry_origin
            },
            "incidents_created": len(incidents)
        }

# Global Singleton Sensor
host_sensor = HostSecuritySensor()

async def real_host_monitor_loop():
    """
    Continuous background loop that monitors the host system for live security anomalies in real time.
    Differential scans occur every 2.0 seconds, catching newly launched malicious processes or ports instantly.
    Full comprehensive audits run every 10 ticks (~20 seconds) alongside periodic telemetry heartbeats.
    """
    logger.info("Real Host Security Sensor real-time monitoring loop started (2.0s tick).")
    import asyncio

    # Initial short delay for app startup
    await asyncio.sleep(2)

    tick = 0
    initial_full_done = False

    while True:
        try:
            if stream_manager.host_monitoring_active:
                gen = host_sensor.scan_generation

                def _audit_worker(full: bool, current_gen: int):
                    db_worker = SessionLocal()
                    try:
                        if full:
                            alerts = host_sensor.run_full_audit(db_worker, check_active=True, generation=current_gen)
                        else:
                            alerts = host_sensor.run_fast_audit(db_worker, check_active=True, generation=current_gen)

                        if host_sensor.is_scan_cancelled(current_gen):
                            logger.info("Host monitoring paused mid-audit; discarding findings and rolling back.")
                            db_worker.rollback()
                            return [], [], {}

                        if not alerts:
                            return [], [], {}

                        incidents = host_sensor.affected_incidents(db_worker, alerts)
                        stats_dict = dashboard_stats(db_worker)
                        alert_dicts = [
                            {
                                "id": str(a.id),
                                "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if isinstance(a.timestamp, datetime) else str(a.timestamp),
                                "severity": a.severity,
                                "risk_score": a.risk_score,
                                "event_type": a.event_type,
                                "description": a.description,
                                "source_type": a.source_type,
                                "telemetry_origin": a.telemetry_origin,
                                "source_ip": a.source_ip,
                                "destination_ip": a.destination_ip,
                                "mitre_technique": a.mitre_technique,
                                "status": a.status
                            }
                            for a in alerts
                        ]
                        incident_dicts = [
                            {
                                "id": str(i.id),
                                "title": i.title,
                                "description": i.description,
                                "risk_score": i.risk_score,
                                "alert_count": i.alert_count,
                                "mitre_technique": i.mitre_technique,
                                "status": i.status
                            }
                            for i in incidents
                        ]
                        return alert_dicts, incident_dicts, stats_dict
                    except Exception as ex:
                        db_worker.rollback()
                        logger.error(f"Error in host audit worker thread: {ex}", exc_info=True)
                        return [], [], {}
                    finally:
                        db_worker.close()

                is_full_audit = (not initial_full_done or (tick % 10 == 0))
                alert_payloads, incident_payloads, stats_payload = await asyncio.to_thread(_audit_worker, is_full_audit, gen)
                if is_full_audit:
                    initial_full_done = True

                if alert_payloads and stream_manager.host_monitoring_active and not host_sensor.is_scan_cancelled(gen):
                    for index, a_dict in enumerate(alert_payloads):
                        payload = {
                            "type": "LIVE_THREAT",
                            "origin": a_dict.get("telemetry_origin", "HOST_TELEMETRY"),
                            "alert": a_dict,
                            "stats": stats_payload,
                            # Incidents belong to the whole scan: announce them once
                            "new_incidents": incident_payloads if index == 0 else []
                        }
                        await stream_manager.broadcast(payload)
                        logger.info(f"Broadcasted REAL host security alert: {a_dict.get('description')}")
                elif tick % 5 == 0 and stream_manager.active_connections:
                    host_info = host_sensor.get_host_info()
                    host_info["monitoring_active"] = stream_manager.host_monitoring_active
                    host_info["simulation_active"] = stream_manager.simulation_active
                    await stream_manager.broadcast({
                        "type": "HEARTBEAT",
                        "origin": "HOST_TELEMETRY",
                        "is_sensitive": True,
                        "host_info": host_info
                    })
            tick += 1
            await asyncio.sleep(2.0)
        except asyncio.CancelledError:
            logger.info("Host monitor background loop cancelled cleanly.")
            raise
        except Exception as e:
            logger.error(f"Error in host monitor loop: {e}", exc_info=True)
            await asyncio.sleep(2.0)
