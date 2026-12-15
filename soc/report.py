"""Incident report generation (Markdown + JSON)."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from datetime import datetime

from .audit import Finding
from .detections import SEVERITY_ORDER, Alert
from .parsers import Event


def risk_score(alerts: Sequence[Alert], findings: Sequence[Finding]) -> int:
    weights = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
    return min(100, sum(weights[a.severity] for a in alerts) +
               sum(weights[f.severity] for f in findings))


def to_markdown(events: Sequence[Event], alerts: list[Alert], findings: list[Finding]) -> str:
    score = risk_score(alerts, findings)
    level = "CRITICAL" if score >= 75 else "HIGH" if score >= 40 else "MODERATE" if score >= 15 else "LOW"
    sev = Counter(a.severity for a in alerts)
    lines = [
        "# Security Operations Report",
        f"_Generated {datetime.now():%Y-%m-%d %H:%M}_",
        "",
        "## Executive summary",
        f"- **Risk score:** {score}/100 ({level})",
        f"- **Events analysed:** {len(events)}",
        f"- **Alerts:** {len(alerts)} "
        + "(" + ", ".join(f"{k}: {sev[k]}" for k in SEVERITY_ORDER if sev[k]) + ")" if alerts else "- **Alerts:** 0",
        f"- **Configuration / dependency findings:** {len(findings)}",
    ]
    top = Counter(a.entity for a in alerts).most_common(5)
    if top:
        lines += ["", "## Top offending entities", "| Entity | Alerts |", "|---|---|"]
        lines += [f"| `{e}` | {c} |" for e, c in top]
    if alerts:
        lines += ["", "## Alerts", "| Severity | Rule | MITRE ATT&CK | Summary | First seen |",
                  "|---|---|---|---|---|"]
        lines += [f"| {a.severity.upper()} | {a.rule} | {a.mitre} | {a.summary} | {a.first_seen:%Y-%m-%d %H:%M:%S} |"
                  for a in alerts]
    if findings:
        lines += ["", "## Vulnerabilities & misconfigurations", "| Severity | Check | Issue | Fix |",
                  "|---|---|---|---|"]
        lines += [f"| {f.severity.upper()} | {f.check} | {f.description} | {f.remediation} |"
                  for f in sorted(findings, key=lambda f: -SEVERITY_ORDER[f.severity])]
    lines += ["", "## Recommended actions"]
    rules = {a.rule for a in alerts}
    recs = []
    if rules & {"ssh_brute_force", "password_spraying"}:
        recs.append("Block offending IPs at the firewall and enable fail2ban or an equivalent.")
    if "success_after_failures" in rules:
        recs.append("**Treat affected accounts as compromised:** reset credentials, review sessions, rotate keys.")
    if any(r.startswith("web_") for r in rules):
        recs.append("Review WAF rules; confirm the application uses parameterised queries and output encoding.")
    if "suspicious_sudo" in rules:
        recs.append("Audit sudoers and review the commands listed above with their owners.")
    if findings:
        recs.append("Remediate the configuration and dependency findings, highest severity first.")
    lines += [f"{i}. {r}" for i, r in enumerate(recs or ["No action required."], 1)]
    return "\n".join(lines) + "\n"


def to_json(alerts: list[Alert], findings: list[Finding]) -> str:
    return json.dumps({"risk_score": risk_score(alerts, findings),
                       "alerts": [asdict(a) for a in alerts],
                       "findings": [asdict(f) for f in findings]}, default=str, indent=2)
