"""Autonomous SOC command-line interface.

    python -m soc demo                                   # lab dataset with injected attacks, end to end
    python -m soc analyse auth.log access.log --sshd /etc/ssh/sshd_config --deps requirements.txt --osv -o report.md
    python -m soc watch /var/log/auth.log /var/log/nginx/access.log --webhook URL --slack --metrics-port 9108
    python -m soc rules [--path my_rules/]               # list and validate Sigma rules
    python -m soc evaluate --seeds 10                    # precision / recall / F1 per detector
    python -m soc validate-real                          # run on a public real-world sshd log (Loghub)
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading

from . import audit, detections, parsers, report, simulate


def run_pipeline(logs, sshd=None, deps=None, out=None, json_out=None, osv=False, rules=None,
                 ml=False, baseline=None) -> int:
    events = [e for p in logs for e in parsers.load(p)]
    base = [e for p in baseline for e in parsers.load(p)] if baseline else None
    alerts = detections.detect(events, rules=rules, ml=ml, baseline=base)
    findings = []
    if sshd:
        findings += audit.audit_sshd_config(open(sshd).read(), sshd)
    if deps:
        text = open(deps).read()
        findings += audit.audit_requirements_online(text, deps) if osv else audit.audit_requirements(text, deps)
    md = report.to_markdown(events, alerts, findings)
    if out:
        open(out, "w").write(md)
    if json_out:
        open(json_out, "w").write(report.to_json(alerts, findings))
    print(md if not out else f"report written to {out}")
    score = report.risk_score(alerts, findings)
    print(f"[soc] events={len(events)} alerts={len(alerts)} findings={len(findings)} risk={score}/100",
          file=sys.stderr)
    return 2 if any(a.severity == "critical" for a in alerts) else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="soc", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo")
    d.add_argument("--dir", default="lab_data")
    d.add_argument("-o", "--out", default="report.md")
    a = sub.add_parser("analyse")
    a.add_argument("logs", nargs="+")
    a.add_argument("--sshd")
    a.add_argument("--deps")
    a.add_argument("--osv", action="store_true", help="query OSV.dev live for dependency CVEs")
    a.add_argument("--rules", nargs="+", help="Sigma rule files/directories (default: bundled pack)")
    a.add_argument("--ml", action="store_true", help="add ML anomaly detection (hunting aid)")
    a.add_argument("--baseline", nargs="+", help="logs of normal traffic to train the ML model on")
    a.add_argument("-o", "--out")
    a.add_argument("--json")
    w = sub.add_parser("watch", help="follow log files and alert in real time")
    w.add_argument("logs", nargs="+")
    w.add_argument("--rules", nargs="+")
    w.add_argument("--jsonl", help="append alerts to this file (default: stdout)")
    w.add_argument("--webhook", help="POST alerts to this URL")
    w.add_argument("--slack", action="store_true", help="send Slack-formatted webhook bodies")
    w.add_argument("--metrics-port", type=int, help="serve Prometheus metrics on this port")
    w.add_argument("--from-start", action="store_true", help="process existing content first")
    w.add_argument("--interval", type=float, default=0.5)
    r = sub.add_parser("rules", help="list and validate Sigma rules")
    r.add_argument("--path", nargs="+")
    e = sub.add_parser("evaluate", help="detection quality on labelled synthetic traffic")
    e.add_argument("--seeds", type=int, default=10)
    e.add_argument("--json")
    v = sub.add_parser("validate-real", help="run on the public Loghub OpenSSH log")
    v.add_argument("--json")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        paths = simulate.generate(args.dir)
        return run_pipeline([paths["auth"], paths["web"]], paths["sshd"], paths["deps"], args.out)
    if args.cmd == "analyse":
        return run_pipeline(args.logs, args.sshd, args.deps, args.out, args.json, args.osv, args.rules,
                            args.ml, args.baseline)
    if args.cmd == "rules":
        from .sigma import DEFAULT_RULES, load_rules
        rules, corrs = load_rules(args.path or [DEFAULT_RULES])
        for x in [*rules, *corrs]:
            kind = getattr(x, "type", "detection")
            print(f"{x.level:<13} {kind:<16} {x.name:<24} {', '.join(t for t in x.tags if t.startswith('attack.t'))}")
        print(f"{len(rules)} rules, {len(corrs)} correlations: all valid")
        return 0
    if args.cmd == "evaluate":
        from . import evaluation
        res = evaluation.evaluate(range(args.seeds))
        print(evaluation.to_markdown(res))
        if args.json:
            json.dump(res, open(args.json, "w"), indent=2)
        return 0
    if args.cmd == "validate-real":
        from . import datasets
        res = datasets.validate_openssh(datasets.fetch("loghub-openssh-2k"))
        print(json.dumps(res, indent=2))
        if args.json:
            json.dump(res, open(args.json, "w"), indent=2)
        return 0 if res["heavy_attacker_recall"] == 1.0 else 1

    # watch
    from .sigma import Engine, load_rules
    from .stream import Follower, JsonlSink, Metrics, Pipeline, WebhookSink
    sinks = [JsonlSink(args.jsonl)]
    if args.webhook:
        sinks.append(WebhookSink(args.webhook, "slack" if args.slack else "generic"))
    metrics = Metrics()
    if args.metrics_port:
        metrics.serve(args.metrics_port)
        print(f"[soc] metrics on :{args.metrics_port}/metrics", file=sys.stderr)
    engine = Engine(*load_rules(args.rules)) if args.rules else Engine.default()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    print(f"[soc] watching {', '.join(args.logs)}", file=sys.stderr)
    Pipeline(engine, sinks, metrics).watch(Follower(args.logs, args.from_start), args.interval, stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
