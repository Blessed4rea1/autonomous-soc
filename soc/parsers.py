"""Normalise heterogeneous log sources into a single ``Event`` schema."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime

YEAR = datetime.now().year


@dataclass
class Event:
    ts: datetime
    source: str            # "auth" | "web" | "json"
    action: str            # e.g. ssh_fail, ssh_success, sudo, http
    src_ip: str | None = None
    user: str | None = None
    detail: dict = field(default_factory=dict)


_SSH = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
    r"(?P<res>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[\d.]+)")
_SSHD = r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
_INVALID = re.compile(_SSHD + r"Invalid user (?P<user>\S*) from (?P<ip>[\d.]+)")
_BREAKIN = re.compile(_SSHD + r"reverse mapping checking getaddrinfo for \S+ \[(?P<ip>[\d.]+)\] failed"
                      r" - POSSIBLE BREAK-IN ATTEMPT")
_SUDO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssudo:\s+(?P<user>\S+) :.*COMMAND=(?P<cmd>.+)$")
_WEB = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "[^"]*" "(?P<ua>[^"]*)")?')


def _syslog_ts(s: str) -> datetime:
    return datetime.strptime(f"{YEAR} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")


def parse_auth_line(line: str) -> Event | None:
    raw = {"raw": line.rstrip("\n")}
    if m := _SSH.search(line):
        return Event(_syslog_ts(m["ts"]), "auth", "ssh_success" if m["res"] == "Accepted" else "ssh_fail",
                     m["ip"], m["user"], raw)
    if m := _INVALID.search(line):
        return Event(_syslog_ts(m["ts"]), "auth", "ssh_invalid_user", m["ip"], m["user"] or "(empty)", raw)
    if m := _BREAKIN.search(line):
        return Event(_syslog_ts(m["ts"]), "auth", "ssh_break_in_attempt", m["ip"], None, raw)
    if m := _SUDO.search(line):
        return Event(_syslog_ts(m["ts"]), "auth", "sudo", None, m["user"],
                     {"command": m["cmd"].strip(), **raw})
    return None


def parse_auth(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        if (e := parse_auth_line(line)) is not None:
            yield e


def parse_web_line(line: str) -> Event | None:
    if m := _WEB.search(line):
        ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
        return Event(ts, "web", "http", m["ip"], None,
                     {"method": m["method"], "path": m["path"], "status": int(m["status"]),
                      "ua": m["ua"] or "", "raw": line.rstrip("\n")})
    return None


def parse_web(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        if (e := parse_web_line(line)) is not None:
            yield e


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


def load(path: str, kind: str | None = None) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return list(PARSERS[kind or sniff(path)](fh))
