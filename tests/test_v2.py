"""Tests for v0.2: Sigma engine and correlations, streaming, sinks, metrics, ML, evaluation, OSV."""
import json
import os
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from soc import audit, datasets, evaluation, sigma
from soc.ml import AnomalyModel, featurize, ml_anomalies
from soc.parsers import Event, parse_auth_line
from soc.stream import Follower, JsonlSink, Metrics, Pipeline, WebhookSink

T0 = datetime(2026, 1, 1)


def ev(action, ip="1.1.1.1", user="u", sec=0, **detail):
    return Event(T0 + timedelta(seconds=sec), "auth", action, ip, user, detail)


def rule(doc: str):
    return sigma.parse(yaml.safe_load(doc))


def F(**kw):
    return {"raw": "", **kw}


# ------------------------------------------------------------ sigma: matching
@pytest.mark.parametrize("det,fields,expected", [
    ("sel: {c-uri|contains: UNION}\n  condition: sel", F(**{"c-uri": "/?q=1 union select"}), True),
    ("sel: {c-uri|startswith: /admin}\n  condition: sel", F(**{"c-uri": "/admin/x"}), True),
    ("sel: {c-uri|endswith: .php}\n  condition: sel", F(**{"c-uri": "/x.PHP"}), True),
    ("sel: {user: 'ro*t'}\n  condition: sel", F(user="ROOT"), True),          # wildcard, case-insensitive
    ("sel: {user: 'r?ot'}\n  condition: sel", F(user="rooot"), False),
    ("sel: {src_ip|cidr: 10.0.0.0/8}\n  condition: sel", F(src_ip="10.2.3.4"), True),
    ("sel: {src_ip|cidr: 10.0.0.0/8}\n  condition: sel", F(src_ip="11.0.0.1"), False),
    ("sel: {status|gte: 500}\n  condition: sel", F(status=503), True),
    ("sel: {status|lt: 400}\n  condition: sel", F(status=404), False),
    ("sel: {cmd|re: 'curl.*\\|\\s*sh'}\n  condition: sel", F(cmd="curl x | sh"), True),
    ("sel: {cmd|contains|all: [a, b]}\n  condition: sel", F(cmd="xaxb"), True),
    ("sel: {cmd|contains|all: [a, z]}\n  condition: sel", F(cmd="xaxb"), False),
    ("sel: {user: [alice, bob]}\n  condition: sel", F(user="bob"), True),     # list = OR
    ("sel: {user: null}\n  condition: sel", F(user=None), True),
    ("sel: {user|exists: true}\n  condition: sel", F(user="x"), True),
    ("kw: [BREAK-IN]\n  condition: kw", F(raw="... POSSIBLE BREAK-IN ATTEMPT!"), True),
])
def test_modifiers(det, fields, expected):
    r = rule(f"title: t\nid: x\ndetection:\n  {det}\nlevel: low")
    assert r.matcher(fields) is expected


def test_condition_grammar():
    doc = """title: t
id: x
detection:
  sel_a: {a: 1}
  sel_b: {b: 1}
  filter: {c: 1}
  condition: (1 of sel_*) and not filter
level: low"""
    m = rule(doc).matcher
    assert m({"a": 1}) and m({"b": 1}) and not m({"a": 1, "c": 1}) and not m({})
    m2 = rule(doc.replace("(1 of sel_*) and not filter", "all of sel_* or filter")).matcher
    assert m2({"a": 1, "b": 1}) and m2({"c": 1}) and not m2({"a": 1})
    m3 = rule(doc.replace("(1 of sel_*) and not filter", "all of them")).matcher
    assert m3({"a": 1, "b": 1, "c": 1}) and not m3({"a": 1, "b": 1})


@pytest.mark.parametrize("bad", [
    "title: t\nid: x\ndetection: {sel: {a: 1}}\nlevel: low",                         # no condition
    "title: t\nid: x\ndetection: {sel: {a: 1}, condition: sel and}\nlevel: low",     # dangling
    "title: t\nid: x\ndetection: {sel: {a: 1}, condition: nope}\nlevel: low",        # unknown selection
    "title: t\nid: x\ndetection: {sel: {a: 1}, condition: sel}\nlevel: urgent",      # bad level
    "title: t\nid: x\ncorrelation: {type: magic, rules: [a], timespan: 1m}\nlevel: low",
    "title: t\nid: x\ncorrelation: {type: event_count, rules: [a], timespan: 5 minutes}\nlevel: low",
])
def test_invalid_rules_rejected(bad):
    with pytest.raises(sigma.SigmaError):
        rule(bad)


def test_unknown_correlation_reference_rejected(tmp_path):
    (tmp_path / "c.yml").write_text("title: c\nid: c1\ncorrelation: {type: event_count, rules: [ghost],"
                                    " group-by: [src_ip], timespan: 1m, condition: {gte: 2}}\nlevel: high\n")
    with pytest.raises(sigma.SigmaError, match="unknown rules"):
        sigma.load_rules([str(tmp_path)])


def test_bundled_pack_loads_and_has_attack_tags():
    rules, corrs = sigma.load_rules([sigma.DEFAULT_RULES])
    assert len(rules) >= 10 and len(corrs) >= 5
    alerting = [x for x in [*rules, *corrs] if x.alerting]
    assert all(any(t.startswith("attack.t") for t in x.tags) for x in alerting)
    assert len({x.id for x in [*rules, *corrs]}) == len(rules) + len(corrs)  # unique ids


# -------------------------------------------------------- sigma: correlations
def test_event_count_window_and_suppression():
    e = sigma.Engine.default()
    for i in range(30):
        e.process(ev("ssh_fail", sec=i))
    bf = [a for a in e.alerts if a.rule == "ssh_brute_force"]
    assert len(bf) == 1 and bf[0].count == 21  # fired at the 10th failure, then updated (suppressed)


def test_value_count_distinct_users():
    e = sigma.Engine.default()
    for i, u in enumerate(["a", "a", "b", "c", "d"]):
        e.process(ev("ssh_fail", user=u, sec=i * 60))
    assert not any(a.rule == "password_spraying" for a in e.alerts)  # only 4 distinct
    e.process(ev("ssh_invalid_user", user="e", sec=400))             # both rules feed it
    assert any(a.rule == "password_spraying" for a in e.alerts)


def test_temporal_ordered_requires_order_and_window():
    e = sigma.Engine.default()
    e.process(ev("ssh_success", sec=0))          # success BEFORE failures: no compromise
    for i in range(6):
        e.process(ev("ssh_fail", sec=10 + i))
    assert not any(a.rule == "success_after_failures" for a in e.alerts)
    e.process(ev("ssh_success", sec=60))
    assert any(a.rule == "success_after_failures" and a.severity == "critical" for a in e.alerts)
    late = sigma.Engine.default()
    for i in range(6):
        late.process(ev("ssh_fail", ip="2.2.2.2", sec=i))
    late.process(ev("ssh_success", ip="2.2.2.2", sec=3 * 3600))  # outside 30m window
    assert not any(a.rule == "success_after_failures" for a in late.alerts)


def test_groups_are_independent():
    e = sigma.Engine.default()
    for i in range(20):
        e.process(ev("ssh_fail", ip=f"9.9.9.{i % 4}", sec=i))  # 5 each: below threshold
    assert not any(a.rule == "ssh_brute_force" for a in e.alerts)


def test_gc_bounds_state():
    e = sigma.Engine.default()
    for i in range(50):
        e.process(ev("ssh_fail", ip=f"7.7.{i}.1", sec=i))
    assert len(e._windows) >= 50
    e.gc(T0 + timedelta(days=2))
    assert len(e._windows) == 0 and len(e._open) == 0


# ------------------------------------------------------------------- parsers
def test_real_log_line_formats():
    a = parse_auth_line("Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186")
    assert a.action == "ssh_invalid_user" and a.user == "webmaster" and a.src_ip == "173.234.31.186"
    b = parse_auth_line("Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for "
                        "ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!")
    assert b.action == "ssh_break_in_attempt" and "BREAK-IN" in b.detail["raw"]
    assert parse_auth_line("Dec 10 06:55:46 LabSZ sshd[1]: Connection closed by 1.2.3.4 [preauth]") is None


# ---------------------------------------------------------------- streaming
def test_follower_handles_partial_lines_rotation_and_truncation(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("")
    f = Follower([str(p)])
    f.poll()
    with open(p, "a") as fh:
        fh.write("one\ntw")
    assert [x[1] for x in f.poll()] == ["one\n"]
    with open(p, "a") as fh:
        fh.write("o\nold-tail\n")
    os.rename(p, str(p) + ".1")
    p.write_text("new1\n")
    assert [x[1].strip() for x in f.poll()] == ["two", "old-tail", "new1"]
    p.write_text("t\n")  # truncate in place
    assert [x[1].strip() for x in f.poll()] == ["t"]
    f.close()


def test_pipeline_streams_alerts_to_jsonl_and_metrics(tmp_path):
    log = tmp_path / "auth.log"
    out = tmp_path / "alerts.jsonl"
    log.write_text("")
    m = Metrics()
    pl = Pipeline(sinks=[JsonlSink(str(out))], metrics=m)
    f = Follower([str(log)])
    f.poll()
    with open(log, "a") as fh:
        for i in range(12):
            fh.write(f"Mar 14 10:00:{i:02d} h sshd[1]: Failed password for root from 6.6.6.6 port 1 ssh2\n")
        fh.write("garbage line\n")
    for path, line in f.poll():
        pl.feed(path, line)
    alerts = [json.loads(x) for x in out.read_text().splitlines()]
    assert [a["rule"] for a in alerts] == ["ssh_brute_force"] and alerts[0]["entity"] == "6.6.6.6"
    text = m.render()
    assert 'soc_events_total{source="auth"} 12' in text and "soc_unparsed_lines_total 1" in text
    assert 'soc_alerts_total{rule="ssh_brute_force",severity="high"} 1' in text


class _Hook(BaseHTTPRequestHandler):
    bodies: list = []
    fail_first = 0

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if _Hook.fail_first > 0:
            _Hook.fail_first -= 1
            self.send_response(503)
        else:
            _Hook.bodies.append(json.loads(body))
            self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def hook():
    _Hook.bodies, _Hook.fail_first = [], 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _alert():
    return sigma.Alert("ssh_brute_force", "high", "T1110.001", "SSH brute force: 10 events", T0, T0, "6.6.6.6")


def test_webhook_retries_then_delivers_slack_format(hook):
    _Hook.fail_first = 2
    s = WebhookSink(hook, "slack", retries=3, backoff=0.01)
    s(_alert())
    assert s.sent == 1 and s.failed == 0
    assert "*HIGH*" in _Hook.bodies[0]["text"] and "T1110.001" in _Hook.bodies[0]["text"]


def test_webhook_gives_up_and_counts_failure(hook, capsys):
    _Hook.fail_first = 10
    s = WebhookSink(hook, retries=1, backoff=0.01)
    s(_alert())
    assert s.failed == 1 and "delivery failed" in capsys.readouterr().err


def test_metrics_http_endpoint():
    import urllib.request
    m = Metrics()
    srv = m.serve(0, "127.0.0.1")
    try:
        body = urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/metrics").read().decode()
        assert "# TYPE soc_alerts_total counter" in body
    finally:
        srv.shutdown()


# --------------------------------------------------------- ML + evaluation
def test_featurize_shapes_and_values():
    ds = evaluation.labelled_dataset(0)
    keys, X = featurize(ds.events)
    assert X.shape == (len(keys), 12) and (X[:, 2] <= 1).all()


def test_anomaly_model_calibrates_to_fp_budget():
    base = evaluation.labelled_dataset(1000, attacks=False)
    m = AnomalyModel(target_fpr=0.05).fit(base.events)
    _, margin = m.score(base.events)
    assert (margin < 0).mean() <= 0.15  # roughly the requested budget on its own baseline
    with pytest.raises(ValueError):
        AnomalyModel(algorithm="svm")


def test_ml_flags_brute_force_and_is_low_severity():
    ds = evaluation.labelled_dataset(0)
    base = evaluation.labelled_dataset(1000, attacks=False)
    alerts = ml_anomalies(ds.events, base.events)
    assert all(a.rule == "ml_anomaly" and a.severity == "low" for a in alerts)
    assert ml_anomalies(ds.events[:3]) == []  # too little data: no crash, no alerts


def test_evaluation_signature_quality_regression_gate():
    res = evaluation.evaluate(range(3))
    assert res["sigma"]["precision"] == 1.0 and res["sigma"]["recall"] >= 0.8
    assert res["sigma+stats"]["recall"] == 1.0
    assert res["ml: lof"]["recall"] > res["ml: iforest"]["recall"]
    md = evaluation.to_markdown(res)
    assert "T1110.001" in md and "| sigma |" in md


# ---------------------------------------------------------------- OSV.dev
class _OSV(BaseHTTPRequestHandler):
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["queries"]
        results = [{"vulns": [{"id": "GHSA-xxxx", "aliases": ["CVE-2023-30861"], "summary": "cookie leak",
                               "database_specific": {"severity": "HIGH"}}]} if x["package"]["name"] == "flask"
                   else {} for x in q]
        body = json.dumps({"results": results}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_osv_lookup_batch_and_cache(tmp_path, monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OSV)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("SOC_OSV_URL", f"http://127.0.0.1:{srv.server_address[1]}")
    cache = str(tmp_path / "osv.json")
    try:
        f = audit.audit_requirements_online("flask==2.2.2\nrequests==2.32.3\nnumpy\n", cache_path=cache)
    finally:
        srv.shutdown()
    checks = {x.check: x for x in f}
    assert checks["deps.flask"].severity == "high" and "CVE-2023-30861" in checks["deps.flask"].description
    assert "deps.numpy" in checks and "deps.requests" not in checks
    # server is gone: the cache answers
    again = audit.osv_lookup([("flask", "2.2.2")], cache_path=cache)
    assert again[("flask", "2.2.2")][0]["id"] == "GHSA-xxxx"


def test_osv_unreachable_falls_back_offline(monkeypatch):
    monkeypatch.setenv("SOC_OSV_URL", "http://127.0.0.1:9")
    f = audit.audit_requirements_online("flask==2.2.2\n")
    assert {x.check for x in f} == {"deps.flask", "deps.osv_unreachable"}


# ------------------------------------------------------------- real data
def test_loghub_validation_when_available():
    path = os.path.join(os.environ.get("SOC_DATA", os.path.expanduser("~/.cache/soc")), "OpenSSH_2k.log")
    if not os.path.exists(path):
        pytest.skip("real dataset not downloaded (CI job 'real-logs' runs it)")
    res = datasets.validate_openssh(path)
    assert res["heavy_attacker_recall"] == 1.0 and res["compromise_alerts"] == 0
