"""Public real-world log datasets for validation (downloaded on demand, SHA-256 verified).

Loghub (He et al., ISSRE 2023; https://github.com/logpai/loghub) publishes real
system logs for research. ``OpenSSH_2k`` is 2,000 lines of sshd logs from an
internet-facing lab server ("LabSZ") under live brute-force attack.
The data is not redistributed in this repository.
"""
from __future__ import annotations

import hashlib
import os
import urllib.request
from collections import Counter

LOGHUB_COMMIT = "dd61d0952749ee7963bde24220d1be5ede023033"
DATASETS = {
    "loghub-openssh-2k": (
        f"https://raw.githubusercontent.com/logpai/loghub/{LOGHUB_COMMIT}/OpenSSH/OpenSSH_2k.log",
        "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f",
    ),
}


def fetch(name: str, cache_dir: str | None = None) -> str:
    url, sha = DATASETS[name]
    d = cache_dir or os.environ.get("SOC_DATA") or os.path.join(os.path.expanduser("~"), ".cache", "soc")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, os.path.basename(url))
    if not os.path.exists(path) or hashlib.sha256(open(path, "rb").read()).hexdigest() != sha:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != sha:
            raise OSError(f"checksum mismatch for {name}: {digest}")
        with open(path, "wb") as fh:
            fh.write(data)
    return path


def validate_openssh(path: str) -> dict:
    """Run the full pipeline on the real log and summarise what it finds."""
    from .detections import detect
    from .parsers import load
    events = load(path, "auth")
    alerts = detect(events)
    fails = Counter(e.src_ip for e in events if e.action in ("ssh_fail", "ssh_invalid_user"))
    heavy = {ip for ip, n in fails.items() if n >= 20}  # unambiguous attackers by volume
    flagged = {a.entity for a in alerts if a.rule in ("ssh_brute_force", "password_spraying")}
    return {
        "lines": sum(1 for _ in open(path)),
        "events": len(events),
        "alerts_by_rule": dict(Counter(a.rule for a in alerts)),
        "heavy_attackers": sorted(heavy),
        "flagged_sources": sorted(flagged),
        "heavy_attacker_recall": len(heavy & flagged) / len(heavy) if heavy else 1.0,
        "compromise_alerts": sum(a.rule == "success_after_failures" for a in alerts),
    }
