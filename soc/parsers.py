"""Normalise heterogeneous log sources into a single ``Event`` schema."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator, Optional

YEAR = datetime.now().year


@dataclass
class Event:
    ts: datetime
    source: str            # "auth" | "web" | "json"
    action: str            # e.g. ssh_fail, ssh_success, sudo, http
    src_ip: Optional[str] = None
    user: Optional[str] = None
    detail: dict = field(default_factory=dict)


_SSH = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
    r"(?P<res>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[\d.]+)")
_SUDO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssudo:\s+(?P<user>\S+) :.*COMMAND=(?P<cmd>.+)$")
_WEB = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "[^"]*" "(?P<ua>[^"]*)")?')


def _syslog_ts(s: str) -> datetime:
    return datetime.strptime(f"{YEAR} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")


def parse_auth(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        if m := _SSH.search(line):
            yield Event(_syslog_ts(m["ts"]), "auth",
                        "ssh_success" if m["res"] == "Accepted" else "ssh_fail",
                        m["ip"], m["user"])
        elif m := _SUDO.search(line):
            yield Event(_syslog_ts(m["ts"]), "auth", "sudo", None, m["user"],
                        {"command": m["cmd"].strip()})


def parse_web(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        if m := _WEB.search(line):
            ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
            yield Event(ts, "web", "http", m["ip"], None,
                        {"method": m["method"], "path": m["path"],
                         "status": int(m["status"]), "ua": m["ua"] or ""})


def parse_json(lines: Iterable[str]) -> Iterator[Event]:
    """One JSON object per line with at least ``ts`` (ISO 8601) and ``action``."""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
            yield Event(datetime.fromisoformat(o.pop("ts")), "json", o.pop("action"),
                        o.pop("src_ip", None), o.pop("user", None), o)
        except (ValueError, KeyError):
            continue


PARSERS = {"auth": parse_auth, "web": parse_web, "json": parse_json}


def sniff(path: str) -> str:
    name = path.lower()
    if "auth" in name or "secure" in name:
        return "auth"
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return "json"
    return "web"


def load(path: str, kind: Optional[str] = None) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return list(PARSERS[kind or sniff(path)](fh))
