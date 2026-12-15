"""Detection facade: Sigma rules + correlations, plus statistical and ML anomaly detection.

All rule logic lives in ``soc/rules/*.yml`` (Sigma format) and is evaluated by
``soc.sigma.Engine``. This module adds detectors that are not expressible as Sigma rules.
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Sequence

from .parsers import Event
from .sigma import Alert, Engine

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

__all__ = ["Alert", "SEVERITY_ORDER", "detect", "rate_anomalies"]


def rate_anomalies(events: Sequence[Event], z: float = 3.5) -> list[Alert]:
    """Robust (median/MAD) z-score on per-IP event volume."""
    counts: dict = defaultdict(int)
    span: dict = defaultdict(list)
    for e in events:
        if e.src_ip:
            counts[e.src_ip] += 1
            span[e.src_ip].append(e.ts)
    if len(counts) < 5:
        return []
    vals = list(counts.values())
    med = statistics.median(vals)
    mad = statistics.median(abs(v - med) for v in vals) or 1.0
    out = []
    for ip, c in counts.items():
        score = 0.6745 * (c - med) / mad
        if score > z:
            out.append(Alert("volume_anomaly", "low", "-", f"{ip} produced {c} events (robust z={score:.1f})",
                             min(span[ip]), max(span[ip]), ip, count=c))
    return out


def detect(events: Sequence[Event], rules: Sequence[str] | None = None, ml: bool = False,
           baseline: Sequence[Event] | None = None) -> list[Alert]:
    """Run every detector over a batch of events and return alerts, most severe first."""
    from .sigma import load_rules
    engine = Engine(*load_rules(rules)) if rules else Engine.default()
    alerts = engine.run(events) + rate_anomalies(events)
    if ml:
        from .ml import ml_anomalies
        alerts += ml_anomalies(events, baseline)
    return sorted(alerts, key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen))
