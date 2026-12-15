"""Vulnerability & misconfiguration auditing for systems you own or are
authorised to test. Read-only: it inspects config files and dependency
manifests; it never sends traffic to other hosts."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class Finding:
    check: str
    severity: str
    description: str
    remediation: str
    location: str


SSHD_CHECKS: list[tuple[str, str, str, str, str]] = [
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


def audit_sshd_config(text: str, location: str = "sshd_config") -> list[Finding]:
    settings: dict[str, str] = {}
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
ADVISORIES: dict[str, tuple[str, str]] = {
    "django": ("4.2.14", "Multiple DoS / SQLi issues fixed in 4.2.14"),
    "flask": ("2.2.5", "CVE-2023-30861 session cookie disclosure"),
    "requests": ("2.32.0", "CVE-2024-35195 cert verification bypass in Session"),
    "urllib3": ("1.26.18", "CVE-2023-45803 request body not stripped on redirect"),
    "jinja2": ("3.1.4", "CVE-2024-34064 XSS via xmlattr filter"),
    "pyyaml": ("5.4", "CVE-2020-14343 arbitrary code execution in full_load"),
    "pillow": ("10.3.0", "CVE-2024-28219 buffer overflow"),
    "cryptography": ("42.0.4", "CVE-2024-26130 NULL dereference"),
}


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def audit_requirements(text: str, location: str = "requirements.txt") -> list[Finding]:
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


# ------------------------------------------------------------------ OSV.dev
OSV_URL = "https://api.osv.dev/v1/querybatch"


def _pinned(text: str) -> list[tuple[str, str]]:
    out = []
    for raw in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([\w.]+)", raw.split("#", 1)[0].strip())
        if m:
            out.append((m[1].lower(), m[2]))
    return out


def _severity(vuln: dict) -> str:
    """Map OSV / GHSA severity to our levels (database_specific.severity when present)."""
    s = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    levels = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
    return levels.get(s, "high")


def osv_lookup(packages: list[tuple[str, str]], url: str | None = None, timeout: float = 15.0,
               cache_path: str | None = None) -> dict[tuple[str, str], list[dict]]:
    """Query OSV.dev for known vulnerabilities in pinned PyPI packages (one batched request).

    Results are cached on disk (``cache_path``) keyed by package==version, so repeated
    audits are fast and work offline. Raises OSError if the service is unreachable."""
    import json
    import os
    import urllib.request

    cache: dict = {}
    if cache_path and os.path.exists(cache_path):
        with open(cache_path) as fh:
            cache = json.load(fh)
    todo = [p for p in packages if f"{p[0]}=={p[1]}" not in cache]
    if todo:
        body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v}
                                       for n, v in todo]}).encode()
        req = urllib.request.Request(url or os.environ.get("SOC_OSV_URL", OSV_URL), body,
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            results = json.loads(r.read())["results"]
        for (n, v), res in zip(todo, results, strict=True):
            cache[f"{n}=={v}"] = res.get("vulns", [])
        if cache_path:
            os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
            with open(cache_path, "w") as fh:
                json.dump(cache, fh)
    return {p: cache.get(f"{p[0]}=={p[1]}", []) for p in packages}


def audit_requirements_online(text: str, location: str = "requirements.txt",
                              cache_path: str | None = None) -> list[Finding]:
    """Like ``audit_requirements`` but uses the live OSV.dev database, falling back to the
    bundled offline advisories if the service cannot be reached."""
    try:
        found = osv_lookup(_pinned(text), cache_path=cache_path)
    except OSError:
        return audit_requirements(text, location) + [Finding(
            "deps.osv_unreachable", "info", "OSV.dev unreachable; used the offline advisory list",
            "Re-run with network access for complete results", location)]
    findings = [f for f in audit_requirements(text, location) if f.severity == "low"]  # keep unpinned warnings
    for (pkg, ver), vulns in found.items():
        for v in vulns:
            ids = [v["id"], *[a for a in v.get("aliases", []) if a.startswith("CVE-")]]
            findings.append(Finding(f"deps.{pkg}", _severity(v),
                                    f"{pkg}=={ver}: {', '.join(ids[:3])}: {(v.get('summary') or '')[:120]}",
                                    "Upgrade to a fixed version (see the advisory)", location))
    return findings
