# Autonomous Cybersecurity Operations Centre (SOC)

[![CI](https://github.com/Blessed4rea1/autonomous-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/Blessed4rea1/autonomous-soc/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Deps](https://img.shields.io/badge/dependencies-none-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green)

A defensive security automation platform. It ingests Linux auth logs and web server logs,
correlates them into **MITRE ATT&CK-mapped alerts**, flags statistical anomalies, audits
configurations and dependencies for known weaknesses, and writes an **incident report**
with a risk score and prioritised remediation steps.

> **Scope:** defensive and read-only. The auditor inspects files you own; it sends no
> traffic to other hosts. Use it only on systems you are authorised to monitor.

## Pipeline
```
auth.log ─┐                     ┌─ correlation rules (ATT&CK) ─┐
access.log ├─▶ parsers ─▶ Event ─┤                              ├─▶ report.md / report.json
*.jsonl  ─┘   (normalise)        └─ robust z-score anomalies ───┘        ▲
sshd_config, requirements.txt ──▶ audit (misconfig + known CVEs) ────────┘
```

## Detections
| Rule | ATT&CK | Logic |
|---|---|---|
| SSH brute force | T1110.001 | ≥10 failures per IP in a sliding 5-min window |
| Password spraying | T1110.003 | One IP targeting ≥5 distinct accounts |
| Success after failures | T1078 | Successful login after ≥5 failures: **likely compromise** |
| Suspicious sudo | T1548.003 | `/etc/shadow`, `useradd`, reverse shells, `curl \| sh`, crontab |
| SQLi / traversal / XSS | T1190 / T1083 / T1189 | Signature matching on URL paths |
| Scanner user-agents | T1595 | sqlmap, nikto, nmap, gobuster… |
| Directory enumeration | T1595.003 | ≥30 HTTP 404s in 2 min |
| Volume anomaly | — | Median/MAD robust z-score > 3.5 per IP |

The audit module checks `sshd_config` hardening (root login, password authentication, empty
passwords, protocol 1…) and pinned dependencies against an offline advisory list.

## Quick start
```bash
pip install -e .[dev]
python -m soc demo                 # generates a lab dataset with injected attacks, then analyses it
python -m soc analyse /var/log/auth.log /var/log/nginx/access.log \
    --sshd /etc/ssh/sshd_config --deps requirements.txt -o report.md --json report.json
pytest -q
```
The exit code is `2` when a critical alert fires, so the tool can gate a cron job or CI pipeline.

## Demo result
On the bundled simulation (440 events: benign traffic plus a brute force that ends in a
compromise and a sqlmap scan), it raises **11 alerts** with **0 false positives** on benign
hosts and **7 audit findings**. See [`docs/sample-report.md`](docs/sample-report.md).

## Roadmap
- [ ] Sigma rule loader
- [ ] Live tailing (`inotify`) + Slack/webhook alerting
- [ ] GeoIP / threat-intel enrichment
- [ ] OSV.dev online advisory lookup
- [ ] ML anomaly detection (Isolation Forest) on session features

## License
MIT © Anfal Mohamoud
