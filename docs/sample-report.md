# Security Operations Report
_Generated 2026-12-15 09:11_

## Executive summary
- **Risk score:** 100/100 (CRITICAL)
- **Events analysed:** 440
- **Alerts:** 11 (critical: 1, high: 5, medium: 3, low: 2)
- **Configuration / dependency findings:** 7

## Top offending entities
| Entity | Alerts |
|---|---|
| `198.51.100.23` | 6 |
| `203.0.113.66` | 4 |
| `deploy` | 1 |

## Alerts
| Severity | Rule | MITRE ATT&CK | Summary | First seen |
|---|---|---|---|---|
| CRITICAL | success_after_failures | T1078 Valid Accounts | deploy logged in from 203.0.113.66 after 40 failures | 2026-03-14 10:03:00 |
| HIGH | ssh_brute_force | T1110.001 Password Guessing | 40 failed SSH logins from 203.0.113.66 within 0:05:00 | 2026-03-14 10:00:00 |
| HIGH | password_spraying | T1110.003 Password Spraying | 203.0.113.66 tried 9 distinct accounts | 2026-03-14 10:00:00 |
| HIGH | web_sql_injection | T1190 Exploit Public-Facing Application | 2 sql injection request(s) from 198.51.100.23 | 2026-03-14 11:00:00 |
| HIGH | web_path_traversal | T1083 File and Directory Discovery | 2 path traversal request(s) from 198.51.100.23 | 2026-03-14 11:00:02 |
| HIGH | web_xss | T1189 Drive-by Compromise | 2 xss request(s) from 198.51.100.23 | 2026-03-14 11:00:03 |
| MEDIUM | suspicious_sudo | T1548.003 Sudo and Sudo Caching | deploy ran sensitive command via sudo | 2026-03-14 10:04:00 |
| MEDIUM | web_scanner_ua | T1595 Active Scanning | 60 scanner ua request(s) from 198.51.100.23 | 2026-03-14 11:00:00 |
| MEDIUM | directory_enumeration | T1595.003 Wordlist Scanning | 52 404s from 198.51.100.23 within 0:02:00 | 2026-03-14 11:00:08 |
| LOW | volume_anomaly | T1498 Network Denial of Service | 203.0.113.66 produced 41 events (robust z=10.8) | 2026-03-14 10:00:00 |
| LOW | volume_anomaly | T1498 Network Denial of Service | 198.51.100.23 produced 60 events (robust z=17.2) | 2026-03-14 11:00:00 |

## Vulnerabilities & misconfigurations
| Severity | Check | Issue | Fix |
|---|---|---|---|
| HIGH | sshd.PermitRootLogin | Root can log in over SSH (PermitRootLogin yes) | Set PermitRootLogin no (or prohibit-password) |
| HIGH | deps.flask | flask==2.2.2: CVE-2023-30861 session cookie disclosure | Upgrade to >= 2.2.5 |
| HIGH | deps.requests | requests==2.31.0: CVE-2024-35195 cert verification bypass in Session | Upgrade to >= 2.32.0 |
| MEDIUM | sshd.PasswordAuthentication | Password auth enabled (brute-force exposure) (PasswordAuthentication yes) | Use keys only: PasswordAuthentication no |
| LOW | sshd.X11Forwarding | X11 forwarding enabled (X11Forwarding yes) | Set X11Forwarding no |
| LOW | sshd.MaxAuthTries | MaxAuthTries is high (MaxAuthTries 10) | Set MaxAuthTries 3-4 |
| LOW | deps.numpy | numpy is unpinned | Pin exact versions for reproducible, auditable builds |

## Recommended actions
1. Block offending IPs at the firewall and enable fail2ban or an equivalent.
2. **Treat affected accounts as compromised:** reset credentials, review sessions, rotate keys.
3. Review WAF rules; confirm the application uses parameterised queries and output encoding.
4. Audit sudoers and review the commands listed above with their owners.
5. Remediate the configuration and dependency findings, highest severity first.
