from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

SYSLOG_TS = re.compile(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")
IP_RE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")


def extract_ip(text: str) -> Optional[str]:
    match = IP_RE.search(text)
    return match.group("ip") if match else None


def extract_timestamp(text: str, year: Optional[int] = None) -> Optional[str]:
    match = SYSLOG_TS.search(text)
    if not match:
        return None

    year = year or datetime.now().year
    month = MONTHS.get(match.group("month"))
    day = int(match.group("day"))
    time_part = match.group("time")

    try:
        dt = datetime.strptime(f"{year}-{month:02d}-{day:02d} {time_part}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None

    return dt.isoformat(sep=" ")
