from datetime import datetime, timedelta

from soc import audit, detections, parsers, report, simulate
from soc.parsers import Event


def _fails(ip, n, users=("root",), start=datetime(2026, 1, 1)):
    return [Event(start + timedelta(seconds=i), "auth", "ssh_fail", ip, users[i % len(users)])
            for i in range(n)]


def test_parse_auth_and_web():
    auth = ["Mar 14 10:00:01 h sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 1 ssh2",
            "Mar 14 10:00:02 h sshd[2]: Accepted publickey for bob from 10.0.0.5 port 2 ssh2",
            "Mar 14 10:00:03 h sudo:   bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/useradd x"]
    ev = list(parsers.parse_auth(auth))
    assert [e.action for e in ev] == ["ssh_fail", "ssh_success", "sudo"]
    assert ev[0].user == "admin" and ev[0].src_ip == "1.2.3.4"
    web = ['1.1.1.1 - - [14/Mar/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 404 12 "-" "curl/8"']
    w = list(parsers.parse_web(web))[0]
    assert w.detail["status"] == 404 and w.detail["path"] == "/a?b=1"


def _rules(events):
    return [a for a in detections.detect(events) if a.rule != "volume_anomaly"]


def test_brute_force_threshold():
    assert [a for a in _rules(_fails("9.9.9.9", 9)) if a.rule == "ssh_brute_force"] == []
    alerts = [a for a in _rules(_fails("9.9.9.9", 12)) if a.rule == "ssh_brute_force"]
    assert len(alerts) == 1 and alerts[0].entity == "9.9.9.9"


def test_brute_force_respects_window():
    slow = [Event(datetime(2026, 1, 1) + timedelta(minutes=i), "auth", "ssh_fail", "8.8.8.8", "u")
            for i in range(20)]  # one per minute -> at most 6 in any 5-minute window
    assert not any(a.rule == "ssh_brute_force" for a in _rules(slow))


def test_spraying_and_compromise():
    ev = _fails("5.5.5.5", 10, users=("a", "b", "c", "d", "e"))
    ev.append(Event(datetime(2026, 1, 1, 0, 1), "auth", "ssh_success", "5.5.5.5", "c"))
    rules = {a.rule for a in detections.detect(ev)}
    assert {"password_spraying", "success_after_failures"} <= rules
    assert detections.detect(ev)[0].severity == "critical"  # sorted by severity


def test_web_signatures():
    mk = lambda p, ua="x": Event(datetime(2026, 1, 1), "web", "http", "7.7.7.7", None,
                                 {"path": p, "status": 200, "ua": ua, "method": "GET"})
    ev = [mk("/?id=1 UNION SELECT 1"), mk("/f?x=../../etc/passwd"), mk("/q=<script>"),
          mk("/", "sqlmap/1.7")]
    rules = {a.rule for a in _rules(ev)}
    assert rules == {"web_sql_injection", "web_path_traversal", "web_xss", "web_scanner_ua"}


def test_benign_traffic_is_quiet():
    ev = [Event(datetime(2026, 1, 1) + timedelta(seconds=i), "web", "http", f"10.0.0.{i % 20}", None,
                {"path": "/products", "status": 200, "ua": "Mozilla", "method": "GET"}) for i in range(200)]
    assert detections.detect(ev) == []


def test_sshd_audit():
    f = audit.audit_sshd_config("PermitRootLogin yes\n# PasswordAuthentication yes\nPasswordAuthentication no\n")
    assert [x.check for x in f] == ["sshd.PermitRootLogin"]


def test_requirements_audit():
    f = audit.audit_requirements("flask==2.2.2\nrequests==2.32.3\nnumpy\n")
    checks = {x.check: x.severity for x in f}
    assert checks == {"deps.flask": "high", "deps.numpy": "low"}


def test_end_to_end_demo(tmp_path):
    paths = simulate.generate(str(tmp_path))
    events = parsers.load(paths["auth"]) + parsers.load(paths["web"])
    alerts = detections.detect(events)
    rules = {a.rule for a in alerts}
    for expected in ("ssh_brute_force", "password_spraying", "success_after_failures",
                     "suspicious_sudo", "web_sql_injection", "web_path_traversal",
                     "directory_enumeration"):
        assert expected in rules, expected
    assert not any(a.entity.startswith("10.0.0.") for a in alerts), "benign hosts flagged"
    md = report.to_markdown(events, alerts, audit.audit_sshd_config(open(paths["sshd"]).read()))
    assert "Risk score" in md and "compromised" in md
