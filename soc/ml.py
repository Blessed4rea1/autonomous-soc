"""Unsupervised anomaly detection over per-entity behaviour (LOF or Isolation Forest).

Each source IP is summarised per time window into a feature vector (volume,
authentication failure rate, account diversity, HTTP error rate, URL diversity
and entropy, timing regularity). The model flags entities whose
behaviour deviates from a learned baseline. It is a hunting aid that complements
signatures, not a replacement for them (see the evaluation in the README).
"""
from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

from .parsers import Event
from .sigma import Alert

FEATURES = ["events", "auth_events", "auth_fail_ratio", "distinct_users", "invalid_user_ratio",
            "http_events", "http_4xx_ratio", "http_5xx_ratio", "distinct_paths", "path_entropy",
            "mean_gap_s", "gap_cv"]


def _entropy(items: list[str]) -> float:
    if not items:
        return 0.0
    c = Counter(items)
    n = len(items)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def featurize(events: Sequence[Event], window: timedelta = timedelta(hours=1)):
    """Return (keys, X): one row per (src_ip, window index)."""
    groups: dict = defaultdict(list)
    if not events:
        return [], np.zeros((0, len(FEATURES)))
    t0 = min(e.ts for e in events)
    for e in events:
        if e.src_ip:
            groups[(e.src_ip, int((e.ts - t0) / window))].append(e)
    keys, rows = [], []
    for key, evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        auth = [e for e in evs if e.source == "auth"]
        fails = [e for e in auth if e.action in ("ssh_fail", "ssh_invalid_user")]
        http = [e for e in evs if e.action == "http"]
        paths = [e.detail.get("path", "").split("?")[0] for e in http]
        gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(evs, evs[1:], strict=False)]
        mean_gap = statistics.fmean(gaps) if gaps else 3600.0
        cv = (statistics.pstdev(gaps) / mean_gap) if len(gaps) > 1 and mean_gap > 0 else 1.0
        rows.append([
            len(evs), len(auth), len(fails) / len(auth) if auth else 0.0,
            len({e.user for e in auth if e.user}),
            sum(e.action == "ssh_invalid_user" for e in auth) / len(auth) if auth else 0.0,
            len(http),
            sum(400 <= e.detail.get("status", 0) < 500 for e in http) / len(http) if http else 0.0,
            sum(e.detail.get("status", 0) >= 500 for e in http) / len(http) if http else 0.0,
            len(set(paths)), _entropy(paths), mean_gap, cv,
        ])
        keys.append(key)
    return keys, np.asarray(rows, dtype=float)


def _transform(X: np.ndarray) -> np.ndarray:
    Xt = X.copy()
    for j in (0, 1, 3, 5, 8, 10):  # heavy-tailed counts -> log scale
        Xt[:, j] = np.log1p(Xt[:, j])
    return Xt


AUTH_COLS = [1, 2, 3, 4, 10, 11]
WEB_COLS = [5, 6, 7, 8, 9, 10, 11]
DOMAINS = (("auth", AUTH_COLS, 1), ("web", WEB_COLS, 5))  # (name, feature columns, "has activity" column)


class AnomalyModel:
    """Learn normal behaviour from a *baseline* period, then flag deviations.

    * One model per behaviour domain (SSH auth, HTTP): mixing them in one feature
      space makes rare-but-benign behaviour in one domain look like attacks in the other.
    * ``algorithm``: ``"lof"`` (Local Outlier Factor, novelty mode; default) or
      ``"iforest"`` (Isolation Forest). In the bundled evaluation LOF reaches several times
      the recall of IF at the same false-positive budget, because IF cannot extrapolate:
      points beyond the training range share leaves with the most extreme normal points.
    * The threshold is calibrated on the baseline: the score below which only ``target_fpr``
      of normal entity-windows fall. The operator sets the FP budget directly.
    """

    def __init__(self, target_fpr: float = 0.01, seed: int = 0, algorithm: str = "lof"):
        if algorithm not in ("lof", "iforest"):
            raise ValueError("algorithm must be 'lof' or 'iforest'")
        self.target_fpr, self.seed, self.algorithm = target_fpr, seed, algorithm
        self.models: dict = {}

    def _new(self, n):
        if self.algorithm == "iforest":
            return IsolationForest(n_estimators=300, random_state=self.seed)
        return LocalOutlierFactor(n_neighbors=max(2, min(20, n - 1)), novelty=True)

    def fit(self, events: Sequence[Event]) -> AnomalyModel:
        _, X = featurize(events)
        T = _transform(X) if len(X) else X
        for name, cols, active in DOMAINS:
            mask = X[:, active] > 0 if len(X) else np.zeros(0, bool)
            if mask.sum() < 8:
                continue
            scaler = RobustScaler().fit(T[mask][:, cols])
            Z = scaler.transform(T[mask][:, cols])
            model = self._new(len(Z)).fit(Z)
            base = model.negative_outlier_factor_ if self.algorithm == "lof" else model.score_samples(Z)
            self.models[name] = (cols, active, scaler, model, float(np.quantile(base, self.target_fpr)))
        if not self.models:
            raise ValueError("need at least 8 baseline entity-windows in some domain")
        return self

    def score(self, events: Sequence[Event]):
        """Return (keys, margin): margin < 0 means anomalous in at least one domain."""
        keys, X = featurize(events)
        if not len(X):
            return [], np.zeros(0)
        T = _transform(X)
        margin = np.full(len(X), np.inf)
        for cols, active, scaler, model, thr in self.models.values():
            mask = X[:, active] > 0
            if mask.any():
                s = model.score_samples(scaler.transform(T[mask][:, cols]))
                margin[mask] = np.minimum(margin[mask], s - thr)
        return keys, margin

    def alerts(self, events: Sequence[Event]) -> list[Alert]:
        keys, margin = self.score(events)
        worst: dict = {}
        for (ip, _), m in zip(keys, margin, strict=True):
            if m < 0 and m < worst.get(ip, 0):
                worst[ip] = m
        span: dict = defaultdict(list)
        for e in events:
            if e.src_ip in worst:
                span[e.src_ip].append(e.ts)
        name = "Local Outlier Factor" if self.algorithm == "lof" else "Isolation Forest"
        return [Alert("ml_anomaly", "low", "-", f"{name}: {ip} deviates from the learned baseline (margin {m:.2f})",
                      min(span[ip]), max(span[ip]), ip) for ip, m in sorted(worst.items(), key=lambda kv: kv[1])]


def ml_anomalies(events: Sequence[Event], baseline: Sequence[Event] | None = None,
                 seed: int = 0, target_fpr: float = 0.01, algorithm: str = "lof") -> list[Alert]:
    """Train on ``baseline`` (normal traffic) if given, otherwise on the batch itself, and
    report outlying sources. A clean baseline gives far fewer false positives."""
    try:
        return AnomalyModel(target_fpr, seed, algorithm).fit(baseline or events).alerts(events)
    except ValueError:
        return []
