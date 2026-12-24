"""
app/security/windows_firewall.py
Reads the Windows Defender Firewall configuration from the registry.

The registry is readable without administrator rights, does not depend on the display
language of Windows (netsh output does) and needs no child process.
"""

import logging
import os
from typing import Any, Dict, List, Optional

try:
    import winreg
except ImportError:  # Linux / macOS
    winreg = None

logger = logging.getLogger(__name__)

LOCAL_POLICY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
GROUP_POLICY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
# StandardProfile is the registry name of the "Private" profile
PROFILES = {"Domain": "DomainProfile", "Private": "StandardProfile", "Public": "PublicProfile"}
PROTOCOL_NUMBERS = {"TCP": "6", "UDP": "17"}


def _read_value(path: str, name: str) -> Optional[Any]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _profile_setting(profile_key: str, name: str) -> Optional[int]:
    """A Group Policy value takes precedence over the local one."""
    policy = _read_value(rf"{GROUP_POLICY}\{profile_key}", name)
    return policy if policy is not None else _read_value(rf"{LOCAL_POLICY}\{profile_key}", name)


def profile_states() -> Dict[str, Optional[bool]]:
    """Returns {"Domain": True, "Private": True, "Public": False}; None means unreadable."""
    if winreg is None:
        return {}
    states = {}
    for label, profile_key in PROFILES.items():
        value = _profile_setting(profile_key, "EnableFirewall")
        states[label] = None if value is None else bool(value)
    return states


def allows_inbound_by_default() -> bool:
    """True if any profile accepts inbound connections that match no rule (DefaultInboundAction=0)."""
    if winreg is None:
        return False
    return any(_profile_setting(k, "DefaultInboundAction") == 0 for k in PROFILES.values())


def parse_rule(raw: str) -> Dict[str, List[str]]:
    """Parses 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|...'."""
    rule: Dict[str, List[str]] = {}
    for part in str(raw).split("|"):
        name, sep, value = part.partition("=")
        if sep:
            rule.setdefault(name, []).append(value)
    return rule


def read_rules() -> Optional[List[Dict[str, List[str]]]]:
    if winreg is None:
        return None
    rules: List[Dict[str, List[str]]] = []
    readable = False
    for path in (rf"{LOCAL_POLICY}\FirewallRules", rf"{GROUP_POLICY}\FirewallRules"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                readable = True
                for index in range(winreg.QueryInfoKey(key)[1]):
                    rules.append(parse_rule(winreg.EnumValue(key, index)[1]))
        except OSError as e:
            logger.debug(f"Firewall rules not readable at {path}: {e}")
    return rules if readable else None


def _matches(rule: Dict[str, List[str]], port: int, protocol: str, exe: Optional[str]) -> bool:
    def one(name: str) -> str:
        return rule.get(name, [""])[0]

    if one("Active").upper() != "TRUE" or one("Dir").lower() != "in":
        return False
    if one("Protocol") not in ("", "256", PROTOCOL_NUMBERS.get(protocol.upper(), protocol)):
        return False

    ports = rule.get("LPort", [])
    port_ranges = rule.get("LPort2_10", [])
    if ports or port_ranges:
        in_range = False
        for item in port_ranges:
            low, sep, high = item.partition("-")
            if sep and low.isdigit() and high.isdigit() and int(low) <= port <= int(high):
                in_range = True
        # Named ports such as "RPC" never match a number
        if str(port) not in ports and not in_range:
            return False

    app = one("App")
    if app:
        if exe:
            return os.path.normcase(os.path.expandvars(app)) == os.path.normcase(exe)
        # Unknown program: only a rule that names this port can be attributed to it
        return bool(ports or port_ranges)
    # Rules without a port and program (for example packaged apps) do not describe this port
    return bool(ports or port_ranges)


def inspect_port(port: int, protocol: str = "TCP", exe: Optional[str] = None) -> str:
    """
    Returns "BLOCK", "ALLOW", "DEFAULT_BLOCK", "DEFAULT_ALLOW" or "UNKNOWN" for inbound
    traffic to a local port. A block rule takes precedence over an allow rule.
    """
    rules = read_rules()
    if rules is None:
        return "UNKNOWN"
    actions = {r.get("Action", [""])[0].lower() for r in rules if _matches(r, port, protocol, exe)}
    if "block" in actions:
        return "BLOCK"
    if "allow" in actions:
        return "ALLOW"
    return "DEFAULT_ALLOW" if allows_inbound_by_default() else "DEFAULT_BLOCK"
