# Autonomous Cybersecurity Operations Centre (SOC)

[![CI](https://github.com/Blessed4rea1/autonomous-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/Blessed4rea1/autonomous-soc/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Sigma](https://img.shields.io/badge/rules-Sigma%20v2-6f42c1) ![Prometheus](https://img.shields.io/badge/metrics-Prometheus%20%2B%20Grafana-e6522c) ![Coverage](https://img.shields.io/badge/coverage-%E2%89%A585%25-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green)

A defensive detection platform. It runs a **Sigma rule engine with v2 correlation rules**,
follows logs **in real time**, routes alerts to JSONL, webhooks and Slack, exports
**Prometheus metrics** to a provisioned **Grafana** dashboard, audits dependencies against the live
**OSV.dev** database, and adds ML anomaly detection whose value is **measured, not assumed**.

> **Scope:** defensive and read-only. It analyses logs and files you own and sends no traffic to
> monitored hosts. Use it only on systems you are authorised to monitor.

## Architecture
```
 auth.log ─┐   tail -F (rotation,        Sigma engine                         ┌─ JSONL / stdout
 access.log├─▶ truncation, partial  ─▶  detection rules ─▶ correlations ──────┼─ webhook (retry + backoff)
 *.jsonl  ─┘   lines) + parsers          (modifiers, condition grammar)       ├─ Slack format
                                         event_count · value_count ·          └─ Prometheus /metrics ─▶ Grafana
                                         temporal_ordered (chainable)
 batch mode: + robust-z volume anomalies + optional LOF / Isolation Forest ─▶ Markdown / JSON incident report
 sshd_config, requirements.txt ─▶ hardening audit + OSV.dev (cached, offline fallback)
```

## Sigma engine
- **Detection rules:** field maps (AND) with list values (OR); lists of maps; keyword search over the
  raw line; modifiers `contains`, `startswith`, `endswith`, `re`, `cidr`, `all`, `gt/gte/lt/lte`,
  `exists`; case-insensitive wildcards `*` and `?`; condition grammar with `and/or/not`, parentheses,
  `1 of sel_*` and `all of them`. Webserver rules use the standard Sigma taxonomy (`c-uri`, `c-useragent`, `sc-status`).
- **Sigma v2 correlations:** `event_count`, `value_count` and `temporal_ordered`, grouped by field,
  over sliding windows. Correlations can **reference other correlations**, so multi-stage attacks are expressed as rules:
  ```yaml
  title: Successful SSH login after repeated failures (likely compromise)
  name: success_after_failures
  correlation:
    type: temporal_ordered
    rules: [ssh_failures_5, ssh_login_success]   # ssh_failures_5 is itself an event_count correlation
    group-by: [src_ip]
    timespan: 30m
  level: critical
  tags: [attack.initial-access, attack.t1078, attack.t1110]
  ```
- **Operations:** `level: informational` rules are building blocks that feed correlations without alerting.
  Repeat alerts within a suppression window update the open alert (count, evidence) instead of paging again.
  Correlation state is garbage-collected, so memory stays bounded on long-running streams. Malformed rules,
  unknown references and bad timespans fail loudly at load time.
- **Bundled pack:** 10 rules + 5 correlations (`soc/rules/*.yml`) covering T1110.001, T1110.003,
  T1078, T1548.003, T1190, T1083, T1189, T1595 and T1595.003. Drop your own `.yml` files in with `--rules`.

## Measured detection quality
Labelled synthetic traffic: 10 seeds, 60+ benign hosts per seed, false-positive bait (a 1,440-request
health-check bot, users who mistype passwords, routine admin `sudo`) and six attack scenarios, one of
them a **low-and-slow brute force** designed to stay under every rule threshold. Scored per source IP:

| detectors | precision | precision (medium+) | recall | F1 | false positives | missed |
|---|---|---|---|---|---|---|
| Sigma rules | **1.000** | 1.000 | 0.833 | 0.909 | 0 | low-and-slow (by design) |
| Sigma + volume statistics | 0.857 | **1.000** | **1.000** | **0.923** | 10 (all low: the health-check bot) | none |
| ML: Local Outlier Factor | 0.566 | n/a | 0.433 | 0.478 | 24 | spraying, compromise, most low-and-slow |
| ML: Isolation Forest | 0.157 | n/a | 0.100 | 0.121 | 34 | almost everything |

**What the numbers say:**
- Signatures with correlation are precise and catch every scenario they were written for.
- The cheap robust-z volume detector catches the low-and-slow attack. Its only false positive is the
  monitoring bot, at low severity, which is the kind of alert an analyst allow-lists once.
- Both ML models are trained on a **clean baseline day**, with thresholds **calibrated to a 1%
  false-positive budget** on that baseline, and separate models for auth and web behaviour. Even so,
  they add noise rather than recall here, so ML is **off by default** and positioned as a hunting aid
  (`--ml --baseline normal.log`). LOF beats Isolation Forest about 4× on recall because IF cannot
  extrapolate beyond its training range. That's why LOF is the default.

Run it yourself: `python -m soc evaluate --seeds 10`. CI fails the build if signature precision or recall regresses.

## Validation on real attack logs
[Loghub](https://github.com/logpai/loghub) `OpenSSH_2k` is 2,000 real sshd log lines from an
internet-facing server under attack. It's fetched at a pinned commit with SHA-256 verification and not
redistributed here:
- 715 security events parsed (failed logins, invalid users, reverse-DNS break-in warnings)
- **All 6 heavy attacking sources flagged** by `ssh_brute_force` / `password_spraying`
- **0 false "compromise" alerts**: the log's one genuine login is correctly not treated as a breach

`python -m soc validate-real` reproduces this. It runs in CI on every push.

## Real-time mode
```bash
python -m soc watch /var/log/auth.log /var/log/nginx/access.log \
    --jsonl /var/log/soc/alerts.jsonl --webhook "$SLACK_WEBHOOK" --slack --metrics-port 9108
```
- `tail -F` semantics: it survives logrotate (inode change, draining the old file first), in-place
  truncation and half-written lines
- The webhook sink retries with exponential backoff; failed deliveries are counted and reported, never dropped silently
- `/metrics`: `soc_events_total{source}`, `soc_alerts_total{rule,severity}`, `soc_unparsed_lines_total`
  (parser drift), `soc_last_event_timestamp_seconds` (log freshness)

### Full stack in one command
```bash
docker compose up -d --build      # generator → soc → Prometheus → Grafana
open http://localhost:3000        # dashboard "Autonomous SOC" (provisioned)
```
CI boots this stack on every push and **asserts that brute-force alerts reach Prometheus**, that
the dashboard is provisioned, and that its datasource returns data.

## Vulnerability & misconfiguration audit
- `sshd_config` hardening (root login, password authentication, empty passwords, protocol 1, MaxAuthTries…)
- Dependencies: `--osv` queries the **OSV.dev** batch API (GHSA/CVE IDs, severities). Results are cached
  on disk, and when the service is unreachable it falls back to a bundled offline list and says so in the report.

## Quick start
```bash
pip install -e .[dev]
python -m soc demo                       # lab dataset with injected attacks → report.md (exit 2 = critical)
python -m soc analyse auth.log access.log --sshd /etc/ssh/sshd_config --deps requirements.txt --osv -o report.md
python -m soc rules                      # list + validate the rule pack
python -m soc evaluate --seeds 10        # detection-quality table
python -m soc validate-real              # real-world log validation
pytest -q
```

## CI
| job | proves |
|---|---|
| `test` | ruff, rule-pack validation, 52 tests, coverage gate ≥ 85% (~94%), end-to-end demo |
| `detection-quality` | precision/recall gate on labelled traffic |
| `real-logs` | every heavy attacker in the real Loghub log is flagged, with no false compromise |
| `osv-live` | known-vulnerable pins are reported from the live OSV.dev database |
| `stack` | Docker Compose: alerts reach Prometheus, Grafana dashboard + datasource work, container runs non-root |

## Roadmap
- [ ] Import SigmaHQ community rules via a field-mapping pipeline (pySigma-compatible)
- [ ] Sigma `value_sum` / `temporal` correlation types; `timeframe`-based aggregations
- [ ] journald and Windows EVTX inputs
- [ ] Alert routing rules (severity → channel) and an allow-list file

## License
MIT © Abdiqafar Mohamoud · Loghub data © its authors, downloaded at runtime for research and not redistributed.
