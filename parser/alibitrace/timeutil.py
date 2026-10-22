"""Timestamp normalisation.

Application databases usually store UTC epochs, while logs and prompt history
are written in the host's local time without an offset. Everything is emitted
as ISO-8601 UTC, and the local-time conversion records how its offset was
decided so an investigator can check it.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta, timezone, tzinfo
from email.utils import parsedate_tz
from typing import Iterable, Optional

UTC = timezone.utc


def epoch_to_iso(value) -> Optional[str]:
    if value is None or value == "":
        return None
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    if v > 1e14:      # microseconds (systemd journal)
        v /= 1e6
    elif v > 1e11:    # milliseconds
        v /= 1e3
    try:
        return iso(datetime.fromtimestamp(v, tz=UTC))
    except (OverflowError, OSError, ValueError):
        return None


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("naive datetime passed to iso()")
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(value: str) -> Optional[datetime]:
    """Parse ISO-8601 with an offset or Z; returns an aware datetime or None."""
    if not value:
        return None
    s = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def iso_from_aware_string(value: str) -> Optional[str]:
    dt = parse_iso(value)
    return iso(dt) if dt else None


_OFFSET_RE = re.compile(r"^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$", re.I)


def parse_offset(text: str) -> Optional[timezone]:
    m = _OFFSET_RE.match(text.strip())
    if not m:
        return None
    sign = 1 if m.group(1) == "+" else -1
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
    return timezone(sign * delta)


def format_offset(delta: timedelta) -> str:
    total = int(delta.total_seconds() // 60)
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    return f"{sign}{total // 60:02d}:{total % 60:02d}"


class LocalTime:
    """Converts naive local timestamps to UTC.

    Prefers an IANA zone (handles daylight saving); falls back to a fixed
    offset when the zone database is unavailable or only an offset is known.
    """

    def __init__(self, tz: tzinfo, description: str, method: str):
        self.tz = tz
        self.description = description
        self.method = method

    @classmethod
    def utc(cls, method: str = "default") -> "LocalTime":
        return cls(UTC, "UTC", method)

    @classmethod
    def from_spec(cls, spec: str, method: str) -> Optional["LocalTime"]:
        spec = (spec or "").strip()
        if not spec:
            return None
        if spec.upper() in ("UTC", "Z", "ETC/UTC", "GMT"):
            return cls(UTC, "UTC", method)
        off = parse_offset(spec)
        if off is not None:
            return cls(off, format_offset(off.utcoffset(None)), method)
        try:
            from zoneinfo import ZoneInfo
            return cls(ZoneInfo(spec), spec, method)
        except Exception:
            return None

    def to_utc(self, naive: datetime) -> datetime:
        if naive.tzinfo is not None:
            return naive.astimezone(UTC)
        return naive.replace(tzinfo=self.tz).astimezone(UTC)

    def offset_at(self, naive: datetime) -> timedelta:
        return naive.replace(tzinfo=self.tz).utcoffset() or timedelta(0)


def tz_from_rfc2822(text: str) -> Optional[LocalTime]:
    """Offset from `date -R` output, e.g. 'Wed, 21 Oct 2026 21:07:39 +0800'."""
    parsed = parsedate_tz(text.strip())
    if not parsed or parsed[9] is None:
        return None
    off = timezone(timedelta(seconds=parsed[9]))
    return LocalTime(off, format_offset(off.utcoffset(None)), "collected date -R")


def round_offset(delta: timedelta) -> timedelta:
    """Round an observed local-minus-UTC difference to the nearest 15 minutes."""
    minutes = delta.total_seconds() / 60
    return timedelta(minutes=round(minutes / 15) * 15)


def majority_offset(samples: Iterable[timedelta]) -> tuple[Optional[timedelta], int, int]:
    """Most common rounded offset, its support and the total sample count."""
    counts = Counter(round_offset(s) for s in samples)
    total = sum(counts.values())
    if not counts:
        return None, 0, 0
    best, support = counts.most_common(1)[0]
    return best, support, total
