"""Autonomous SOC command-line interface.

    python -m soc demo                       # build a lab dataset and analyse it end to end
    python -m soc analyse auth.log access.log --sshd /etc/ssh/sshd_config --deps requirements.txt -o report.md
"""
from __future__ import annotations

import argparse
import sys

from . import audit, detections, parsers, report, simulate


def run_pipeline(logs, sshd=None, deps=None, out=None, json_out=None) -> int:
    events = [e for p in logs for e in parsers.load(p)]
    alerts = detections.detect(events)
    findings = []
    if sshd:
        findings += audit.audit_sshd_config(open(sshd).read(), sshd)
    if deps:
        findings += audit.audit_requirements(open(deps).read(), deps)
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
    a.add_argument("-o", "--out")
    a.add_argument("--json")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        paths = simulate.generate(args.dir)
        return run_pipeline([paths["auth"], paths["web"]], paths["sshd"], paths["deps"], args.out)
    return run_pipeline(args.logs, args.sshd, args.deps, args.out, args.json)


if __name__ == "__main__":
    sys.exit(main())
