"""Vulnerability & misconfiguration auditing for systems you own or are
authorised to test. Read-only: it inspects config files and dependency
manifests; it never sends traffic to other hosts."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass
class Finding:
    check: str
    severity: str
    description: str
    remediation: str
    location: str


SSHD_CHECKS: List[Tuple[str, str, str, str, str]] = [
    # key, bad value regex, severity, description, remediation
    ("PermitRootLogin", r"^yes$", "high", "Root can log in over SSH",
     "Set PermitRootLogin no (or prohibit-password)"),
    ("PasswordAuthentication", r"^yes$", "medium", "Password auth enabled (brute-force exposure)",
     "Use keys only: PasswordAuthentication no"),
    ("PermitEmptyPasswords", r"^yes$", "critical", "Empty passwords accepted",
     "Set PermitEmptyPasswords no"),
    ("X11Forwarding", r"^yes$", "low", "X11 forwarding enabled", "Set X11Forwarding no"),
    ("MaxAuthTries", r"^([7-9]|\d{2,})$", "low", "MaxAuthTries is high", "Set MaxAuthTries 3-4"),
    ("Protocol", r"^1", "critical", "SSH protocol 1 is broken", "Remove Protocol 1"),
]


def audit_sshd_config(text: str, location: str = "sshd_config") -> List[Finding]:
    settings: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and " " in line:
            k, v = line.split(None, 1)
            settings.setdefault(k.lower(), v.strip())  # first match wins, like sshd
    findings = []
    for key, bad, sev, desc, fix in SSHD_CHECKS:
        val = settings.get(key.lower())
        if val is not None and re.search(bad, val, re.I):
            findings.append(Finding(f"sshd.{key}", sev, f"{desc} ({key} {val})", fix, location))
    return findings


# Minimal offline advisory database (package -> (first fixed version, advisory)).
ADVISORIES: Dict[str, Tuple[str, str]] = {
    "django": ("4.2.14", "Multiple DoS / SQLi issues fixed in 4.2.14"),
    "flask": ("2.2.5", "CVE-2023-30861 session cookie disclosure"),
    "requests": ("2.32.0", "CVE-2024-35195 cert verification bypass in Session"),
    "urllib3": ("1.26.18", "CVE-2023-45803 request body not stripped on redirect"),
    "jinja2": ("3.1.4", "CVE-2024-34064 XSS via xmlattr filter"),
    "pyyaml": ("5.4", "CVE-2020-14343 arbitrary code execution in full_load"),
    "pillow": ("10.3.0", "CVE-2024-28219 buffer overflow"),
    "cryptography": ("42.0.4", "CVE-2024-26130 NULL dereference"),
}


def _ver(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def audit_requirements(text: str, location: str = "requirements.txt") -> List[Finding]:
    findings = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([\w.]+)", line)
        if not m:
            if re.match(r"^[A-Za-z0-9_.\-]+\s*$", line):
                findings.append(Finding(f"deps.{line}", "low", f"{line} is unpinned",
                                        "Pin exact versions for reproducible, auditable builds", location))
            continue
        pkg, ver = m[1].lower(), m[2]
        if pkg in ADVISORIES and _ver(ver) < _ver(ADVISORIES[pkg][0]):
            fixed, adv = ADVISORIES[pkg]
            findings.append(Finding(f"deps.{pkg}", "high", f"{pkg}=={ver}: {adv}",
                                    f"Upgrade to >= {fixed}", location))
    return findings
