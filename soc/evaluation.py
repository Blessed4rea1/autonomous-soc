"""Detection-quality evaluation on labelled synthetic traffic.

``labelled_dataset`` builds a day of realistic traffic with ground truth: benign
users and services (including false-positive bait such as a chatty health-check
bot, users who mistype passwords and admins running routine sudo) plus attacker
sources running specific ATT&CK techniques, some deliberately below rule thresholds.

Scores are per source entity: an attacker is detected if any alert names its IP;
a benign source with an alert is a false positive.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from .detections import detect
from .parsers import Event
from .sigma import DEFAULT_RULES, load_rules

PATHS = ["/", "/login", "/products", "/products/42", "/cart", "/api/v1/items", "/static/app.js", "/about"]
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "deploy"]


@dataclass
class Dataset:
    events: list[Event]
    attackers: dict[str, str]   # ip -> scenario
    benign: set[str]


def _ip(rng, prefix):
    return f"{prefix}.{rng.randint(1, 254)}"


def labelled_dataset(seed: int = 0, benign_hosts: int = 60, attacks: bool = True) -> Dataset:
    rng = random.Random(seed)
    t0 = datetime(2026, 3, 14, 0, 0, 0)
    ev: list[Event] = []
    benign: set[str] = set()

    def web(ts, ip, path, status=200, ua="Mozilla/5.0"):
        ev.append(Event(ts, "web", "http", ip, None, {"method": "GET", "path": path, "status": status, "ua": ua}))

    def auth(ts, ip, action, user):
        ev.append(Event(ts, "auth", action, ip, user))

    # ---- benign population
    for h in range(benign_hosts):
        ip = f"10.0.{h // 250}.{h % 250 + 2}"
        benign.add(ip)
        start = t0 + timedelta(minutes=rng.randint(0, 1200))
        for _ in range(rng.randint(5, 60)):
            start += timedelta(seconds=rng.expovariate(1 / 90))
            web(start, ip, rng.choice(PATHS), rng.choice([200] * 18 + [304, 404]))
        if rng.random() < 0.4:  # a user who mistypes once or twice, then logs in
            u = rng.choice(USERS)
            ts = t0 + timedelta(minutes=rng.randint(0, 1400))
            for i in range(rng.randint(1, 3)):
                auth(ts + timedelta(seconds=5 * i), ip, "ssh_fail", u)
            auth(ts + timedelta(seconds=20), ip, "ssh_success", u)
    bot = "10.9.0.10"  # monitoring bot: very high volume, perfectly regular, all 200s
    benign.add(bot)
    for i in range(1440):
        web(t0 + timedelta(minutes=i), bot, "/healthz")
    admin = "10.9.0.20"
    benign.add(admin)
    auth(t0 + timedelta(hours=9), admin, "ssh_success", "ops")
    ev.append(Event(t0 + timedelta(hours=9, minutes=1), "auth", "sudo", None, "ops",
                    {"command": "/usr/bin/apt-get update"}))

    attackers: dict[str, str] = {}
    if not attacks:
        return Dataset(sorted(ev, key=lambda e: e.ts), attackers, benign)

    def attacker(name):
        ip = _ip(rng, rng.choice(["203.0.113", "198.51.100", "192.0.2"]))
        while ip in attackers:
            ip = _ip(rng, "203.0.113")
        attackers[ip] = name
        return ip

    # ---- attacks
    ip = attacker("brute_force")
    ts = t0 + timedelta(hours=rng.randint(1, 20))
    for i in range(rng.randint(25, 80)):
        auth(ts + timedelta(seconds=2 * i), ip, "ssh_fail", "root")

    ip = attacker("password_spraying")
    ts = t0 + timedelta(hours=rng.randint(1, 20))
    for i, u in enumerate(["admin", "oracle", "test", "postgres", "ubuntu", "git", "pi", "user"]):
        auth(ts + timedelta(seconds=40 * i), ip, "ssh_invalid_user" if i % 2 else "ssh_fail", u)

    ip = attacker("credential_compromise")
    ts = t0 + timedelta(hours=rng.randint(1, 20))
    for i in range(12):
        auth(ts + timedelta(seconds=3 * i), ip, "ssh_fail", "deploy")
    auth(ts + timedelta(minutes=2), ip, "ssh_success", "deploy")
    ev.append(Event(ts + timedelta(minutes=3), "auth", "sudo", ip, "deploy", {"command": "/bin/cat /etc/shadow"}))

    ip = attacker("sqli_scanner")
    ts = t0 + timedelta(hours=rng.randint(1, 20))
    for i, p in enumerate(["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1 UNION SELECT 1,2",
                           "/download?f=../../../etc/passwd", "/s?q=<script>alert(1)</script>"]):
        web(ts + timedelta(seconds=i), ip, p, 500, "sqlmap/1.7")

    ip = attacker("content_discovery")
    ts = t0 + timedelta(hours=rng.randint(1, 20))
    for i in range(120):
        web(ts + timedelta(milliseconds=400 * i), ip, f"/{rng.choice(['admin', 'backup', '.git', 'old', 'wp'])}{i}",
            404, "Mozilla/5.0")

    ip = attacker("low_and_slow_brute_force")  # 1 attempt / 4 min: under every rule threshold
    ts = t0 + timedelta(hours=1)
    for i in range(200):
        auth(ts + timedelta(minutes=4 * i), ip, "ssh_fail", rng.choice(["root", "admin"]))

    return Dataset(sorted(ev, key=lambda e: e.ts), attackers, benign)


def score(ds: Dataset, alerts) -> dict:
    def metrics(alist):
        flagged = {a.entity for a in alist}
        tp = {ip for ip in ds.attackers if ip in flagged}
        fp = {ip for ip in ds.benign if ip in flagged}
        p = len(tp) / (len(tp) + len(fp)) if tp or fp else 1.0
        r = len(tp) / len(ds.attackers)
        return p, r, (2 * p * r / (p + r) if p + r else 0.0), tp, fp
    p, r, f1, tp, fp = metrics(alerts)
    hi = [a for a in alerts if a.severity in ("medium", "high", "critical")]
    p_hi = metrics(hi)[0] if hi else None  # undefined when a detector emits no medium+ alerts
    return {"precision": p, "recall": r, "f1": f1, "fp": len(fp), "precision_medium_plus": p_hi,
            "missed": sorted(ds.attackers[i] for i in set(ds.attackers) - tp), "false_positives": sorted(fp)}


DETECTORS = ("sigma", "sigma+stats", "ml: lof", "ml: iforest", "all (sigma+stats+lof)")


def _alerts_for(name: str, ds: Dataset, baseline: Dataset):
    from .detections import rate_anomalies
    from .ml import ml_anomalies
    from .sigma import Engine
    if name == "sigma":
        return Engine.default().run(ds.events)
    if name == "sigma+stats":
        return detect(ds.events)
    if name.startswith("ml: "):
        return ml_anomalies(ds.events, baseline.events, algorithm=name[4:])
    return detect(ds.events, ml=True, baseline=baseline.events) + rate_anomalies([])


def evaluate(seeds=range(10)) -> dict:
    out = {}
    data = [(labelled_dataset(s), labelled_dataset(s + 1000, attacks=False)) for s in seeds]
    for name in DETECTORS:
        runs = [score(ds, _alerts_for(name, ds, base)) for ds, base in data]
        n = len(runs)
        missed: dict = {}
        for r in runs:
            for m in r["missed"]:
                missed[m] = missed.get(m, 0) + 1
        out[name] = {k: sum(r[k] for r in runs) / n for k in ("precision", "recall", "f1")}
        hi = [r["precision_medium_plus"] for r in runs if r["precision_medium_plus"] is not None]
        out[name]["precision_medium_plus"] = sum(hi) / len(hi) if hi else None
        out[name].update(false_positives=sum(r["fp"] for r in runs), missed_scenarios=missed, seeds=n)
    return out


def attack_coverage(paths=(DEFAULT_RULES,)) -> list[tuple[str, str, str]]:
    """(technique, rule name, level) for every ATT&CK-tagged rule or correlation."""
    rules, corrs = load_rules(list(paths))
    rows = []
    for r in [*rules, *corrs]:
        for t in r.tags:
            if t.startswith("attack.t"):
                rows.append((t.split(".", 1)[1].upper(), r.name, r.level))
    return sorted(rows)


def to_markdown(results: dict) -> str:
    lines = ["| detectors | precision | precision (medium+) | recall | F1 | false positives | missed scenarios |",
             "|---|---|---|---|---|---|---|"]
    for name, r in results.items():
        missed = ", ".join(f"{k} ({v}/{r['seeds']})" for k, v in sorted(r["missed_scenarios"].items())) or "none"
        pm = "n/a" if r["precision_medium_plus"] is None else f"{r['precision_medium_plus']:.3f}"
        lines.append(f"| {name} | {r['precision']:.3f} | {pm} | {r['recall']:.3f} | "
                     f"{r['f1']:.3f} | {r['false_positives']} | {missed} |")
    lines += ["", "| ATT&CK technique | rule | level |", "|---|---|---|"]
    lines += [f"| {t} | `{n}` | {lv} |" for t, n, lv in attack_coverage()]
    return "\n".join(lines) + "\n"
