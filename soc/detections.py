"""Detection engine: correlation rules mapped to MITRE ATT&CK + statistical anomalies."""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, List, Sequence

from .parsers import Event

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    entity: str
    evidence: List[str] = field(default_factory=list)


Rule = Callable[[Sequence[Event]], List[Alert]]
RULES: List[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


def _windows(times: List[datetime], window: timedelta, threshold: int):
    """Yield (start, end, count) for each sliding window that reaches threshold."""
    times = sorted(times)
    j = 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        if i - j + 1 >= threshold:
            yield times[j], t, i - j + 1


@rule
def ssh_brute_force(events, threshold=10, window=timedelta(minutes=5)):
    fails = defaultdict(list)
    for e in events:
        if e.action == "ssh_fail":
            fails[e.src_ip].append(e.ts)
    out = []
    for ip, ts in fails.items():
        hits = list(_windows(ts, window, threshold))
        if hits:
            peak = max(hits, key=lambda h: h[2])
            out.append(Alert("ssh_brute_force", "high", "T1110.001 Password Guessing",
                             f"{peak[2]} failed SSH logins from {ip} within {window}",
                             min(ts), max(ts), ip, [f"total_failures={len(ts)}"]))
    return out


@rule
def password_spraying(events, min_users=5):
    users = defaultdict(set)
    times = defaultdict(list)
    for e in events:
        if e.action == "ssh_fail":
            users[e.src_ip].add(e.user)
            times[e.src_ip].append(e.ts)
    return [Alert("password_spraying", "high", "T1110.003 Password Spraying",
                  f"{ip} tried {len(u)} distinct accounts", min(times[ip]), max(times[ip]), ip,
                  [f"users={sorted(u)[:10]}"])
            for ip, u in users.items() if len(u) >= min_users]


@rule
def success_after_failures(events, min_fails=5):
    """A successful login after many failures from the same IP: likely compromise."""
    fails = defaultdict(int)
    out = []
    for e in sorted(events, key=lambda e: e.ts):
        if e.action == "ssh_fail":
            fails[e.src_ip] += 1
        elif e.action == "ssh_success" and fails[e.src_ip] >= min_fails:
            out.append(Alert("success_after_failures", "critical", "T1078 Valid Accounts",
                             f"{e.user} logged in from {e.src_ip} after {fails[e.src_ip]} failures",
                             e.ts, e.ts, e.src_ip, [f"user={e.user}"]))
    return out


_SENSITIVE_CMD = re.compile(r"(/etc/shadow|useradd|usermod|chmod\s+[0-7]*7[0-7]*\s+/|"
                            r"nc\s+-e|bash\s+-i|curl[^|]*\|\s*(ba)?sh|crontab)")


@rule
def suspicious_sudo(events):
    return [Alert("suspicious_sudo", "medium", "T1548.003 Sudo and Sudo Caching",
                  f"{e.user} ran sensitive command via sudo", e.ts, e.ts, e.user or "?",
                  [e.detail.get("command", "")])
            for e in events if e.action == "sudo" and _SENSITIVE_CMD.search(e.detail.get("command", ""))]


WEB_SIGNATURES = {
    "sql_injection": (re.compile(r"(\bunion\b.*\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|%27|sleep\(\d)", re.I),
                      "T1190 Exploit Public-Facing Application"),
    "path_traversal": (re.compile(r"(\.\./|%2e%2e%2f|/etc/passwd)", re.I),
                       "T1083 File and Directory Discovery"),
    "xss": (re.compile(r"(<script|%3cscript|javascript:|onerror=)", re.I),
            "T1189 Drive-by Compromise"),
    "scanner_ua": (re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster)", re.I),
                   "T1595 Active Scanning"),
}


@rule
def web_attacks(events):
    grouped = defaultdict(list)
    for e in events:
        if e.action != "http":
            continue
        target = e.detail["path"] + " " + e.detail.get("ua", "")
        for name, (rx, _) in WEB_SIGNATURES.items():
            if rx.search(target):
                grouped[(name, e.src_ip)].append(e)
    out = []
    for (name, ip), evs in grouped.items():
        sev = "medium" if name == "scanner_ua" else "high"
        out.append(Alert(f"web_{name}", sev, WEB_SIGNATURES[name][1],
                         f"{len(evs)} {name.replace('_', ' ')} request(s) from {ip}",
                         evs[0].ts, evs[-1].ts, ip, [e.detail["path"][:120] for e in evs[:5]]))
    return out


@rule
def directory_enumeration(events, threshold=30, window=timedelta(minutes=2)):
    not_found = defaultdict(list)
    for e in events:
        if e.action == "http" and e.detail["status"] == 404:
            not_found[e.src_ip].append(e.ts)
    out = []
    for ip, ts in not_found.items():
        hits = list(_windows(ts, window, threshold))
        if hits:
            out.append(Alert("directory_enumeration", "medium", "T1595.003 Wordlist Scanning",
                             f"{max(h[2] for h in hits)} 404s from {ip} within {window}",
                             min(ts), max(ts), ip))
    return out


def rate_anomalies(events: Sequence[Event], z: float = 3.5) -> List[Alert]:
    """Robust (median/MAD) z-score on per-IP request volume."""
    counts = defaultdict(int)
    span = defaultdict(list)
    for e in events:
        if e.src_ip:
            counts[e.src_ip] += 1
            span[e.src_ip].append(e.ts)
    if len(counts) < 5:
        return []
    vals = list(counts.values())
    med = statistics.median(vals)
    mad = statistics.median(abs(v - med) for v in vals) or 1.0
    out = []
    for ip, c in counts.items():
        score = 0.6745 * (c - med) / mad
        if score > z:
            out.append(Alert("volume_anomaly", "low", "T1498 Network Denial of Service",
                             f"{ip} produced {c} events (robust z={score:.1f})",
                             min(span[ip]), max(span[ip]), ip))
    return out


def detect(events: Sequence[Event]) -> List[Alert]:
    alerts: List[Alert] = []
    for r in RULES:
        alerts.extend(r(events))
    alerts.extend(rate_anomalies(events))
    return sorted(alerts, key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen))
