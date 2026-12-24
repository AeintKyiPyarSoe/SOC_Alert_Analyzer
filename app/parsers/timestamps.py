"""
app/parsers/timestamps.py
Single timestamp interpretation shared by every parser and the alert normalizer.

Rules:
  - Values without a timezone are treated as UTC, regardless of the analyst's machine settings.
  - Syslog timestamps carry no year: the most recent non-future year is used, so December
    logs imported in January are not dated eleven months ahead.
  - Unreadable values are never replaced silently. Parsers hand the original text to the
    normalizer, which marks the alert with is_valid_timestamp=False.
"""

import email.utils
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

_DOTNET_JSON_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_SYSLOG_DATE = re.compile(r"^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$")

_STRPTIME_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",      # Apache / Nginx
    "%d/%b/%Y:%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",      # Windows Event Viewer (en-US)
    "%m/%d/%Y %H:%M:%S",
)

# Tolerated clock skew before a year-less date is considered to be in the future
_FUTURE_TOLERANCE = timedelta(days=1)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _from_epoch(value: float) -> Optional[datetime]:
    try:
        if abs(value) > 1e11:  # milliseconds
            value = value / 1000.0
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse_syslog_timestamp(value: str, now: Optional[datetime] = None) -> Optional[datetime]:
    """Parses 'Mon DD HH:MM:SS' using the latest year that does not lie in the future."""
    text = re.sub(r"\s+", " ", value.strip())
    if not _SYSLOG_DATE.match(text):
        return None
    now = now or datetime.now(timezone.utc)
    # Up to 8 years back so that 29 February always resolves to a leap year
    for year in range(now.year, now.year - 9, -1):
        try:
            dt = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if dt <= now + _FUTURE_TOLERANCE:
            return dt
    return None


def parse_timestamp(value: Any, now: Optional[datetime] = None) -> Optional[datetime]:
    """Returns an aware UTC datetime, or None when the value cannot be interpreted."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return _as_utc(value)
    if isinstance(value, (int, float)):
        return _from_epoch(value)
    if isinstance(value, dict):
        # PowerShell 5.1 ConvertTo-Json may wrap dates as {"value": "/Date(..)/", "DateTime": ".."}
        return parse_timestamp(value.get("value") or value.get("DateTime"), now)
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    m = _DOTNET_JSON_DATE.match(text)
    if m:
        return _from_epoch(float(m.group(1)) / 1000.0)

    if re.fullmatch(r"\d{9,13}(?:\.\d+)?", text):
        return _from_epoch(float(text))

    try:
        return _as_utc(datetime.fromisoformat(text))
    except ValueError:
        pass

    syslog = parse_syslog_timestamp(text, now)
    if syslog:
        return syslog

    for fmt in _STRPTIME_FORMATS:
        try:
            return _as_utc(datetime.strptime(text, fmt))
        except ValueError:
            continue

    try:
        return _as_utc(email.utils.parsedate_to_datetime(text))
    except (TypeError, ValueError, IndexError):
        return None


def to_iso_or_original(value: Any) -> str:
    """
    Returns an ISO 8601 UTC string, or the original text when it cannot be parsed so that
    the normalizer can flag it instead of silently substituting the current time.
    """
    dt = parse_timestamp(value)
    if dt is not None:
        return dt.isoformat()
    return "" if value is None else str(value)
