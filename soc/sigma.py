"""A Sigma rule engine with Sigma v2 correlation support.

Detection rules (https://sigmahq.io/docs/basics/rules.html)
* selections: maps (fields AND-ed, list values OR-ed), lists of maps (OR), keyword lists
* modifiers: contains, startswith, endswith, re, cidr, all, gt, gte, lt, lte, exists
* plain strings: case-insensitive, with ``*`` and ``?`` wildcards
* condition grammar: and / or / not / parentheses / ``1 of sel_*`` / ``all of them``

Correlation rules (https://sigmahq.io/docs/meta/correlations.html)
* ``event_count``      N matching events per group within a timespan
* ``value_count``      N distinct values of a field per group within a timespan
* ``temporal_ordered`` rules A, B, ... seen in order per group within a timespan
Correlations may reference other correlations, so multi-stage attacks can be expressed as rules.

Rules with ``level: informational`` are building blocks: they feed correlations but never alert.
"""
from __future__ import annotations

import fnmatch
import glob
import ipaddress
import os
import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import yaml

from .parsers import Event

Fields = dict
Matcher = Callable[[Fields], bool]

LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}

# Sigma "webserver" taxonomy aliases for our normalised fields.
WEB_ALIASES = {"path": "c-uri", "ua": "c-useragent", "method": "cs-method", "status": "sc-status"}


def event_fields(e: Event) -> Fields:
    f: Fields = {"action": e.action, "source": e.source, "src_ip": e.src_ip, "user": e.user}
    f.update(e.detail)
    for ours, sigma in WEB_ALIASES.items():
        if ours in e.detail:
            f[sigma] = e.detail[ours]
    if e.src_ip:
        f["c-ip"] = e.src_ip
    return f


class SigmaError(ValueError):
    pass


# ------------------------------------------------------------ value matching
def _wildcard(pattern: str) -> re.Pattern:
    return re.compile(fnmatch.translate(pattern), re.IGNORECASE | re.DOTALL)


def _value_matcher(raw, modifiers: list[str]) -> Callable[[object], bool]:
    mods = set(modifiers)
    if raw is None:
        return lambda v: v is None
    if "exists" in mods:
        want = bool(raw)
        return lambda v: (v is not None) == want
    if mods & {"gt", "gte", "lt", "lte"}:
        op = next(m for m in ("gte", "gt", "lte", "lt") if m in mods)
        bound = float(raw)

        def num(v):
            try:
                x = float(v)
            except (TypeError, ValueError):
                return False
            return {"gt": x > bound, "gte": x >= bound, "lt": x < bound, "lte": x <= bound}[op]
        return num
    if "cidr" in mods:
        net = ipaddress.ip_network(str(raw), strict=False)

        def in_net(v):
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False
        return in_net
    if "re" in mods:
        rx = re.compile(str(raw))
        return lambda v: v is not None and rx.search(str(v)) is not None
    if isinstance(raw, bool) or isinstance(raw, (int, float)):
        return lambda v: v is not None and str(v).lower() == str(raw).lower()
    s = str(raw)
    if "contains" in mods:
        s = f"*{s}*"
    elif "startswith" in mods:
        s = f"{s}*"
    elif "endswith" in mods:
        s = f"*{s}"
    rx = _wildcard(s)
    return lambda v: v is not None and rx.match(str(v)) is not None


def _field_matcher(key: str, values) -> Matcher:
    name, *mods = key.split("|")
    vals = values if isinstance(values, list) else [values]
    preds = [_value_matcher(v, mods) for v in vals]
    combine = all if "all" in mods else any

    def match(f: Fields) -> bool:
        v = f.get(name)
        candidates = v if isinstance(v, list) else [v]
        return combine(any(p(c) for c in candidates) for p in preds)
    return match


def _selection(spec) -> Matcher:
    if isinstance(spec, dict):
        parts = [_field_matcher(k, v) for k, v in spec.items()]
        return lambda f: all(p(f) for p in parts)
    if isinstance(spec, list):
        if all(isinstance(x, dict) for x in spec):
            alts = [_selection(x) for x in spec]
            return lambda f: any(a(f) for a in alts)
        kws = [_wildcard(f"*{x}*") for x in spec]  # keyword search over the raw line
        return lambda f: any(rx.match(str(f.get("raw", ""))) for rx in kws)
    raise SigmaError(f"unsupported selection: {spec!r}")


# ---------------------------------------------------------- condition parser
_TOKEN = re.compile(r"\s*(\(|\)|1 of|all of|and\b|or\b|not\b|[\w*]+)", re.IGNORECASE)


def _tokens(cond: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m:
            raise SigmaError(f"cannot parse condition at: {cond[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def compile_condition(cond: str, selections: dict[str, Matcher]) -> Matcher:
    toks = _tokens(cond)
    i = 0

    def peek():
        return toks[i].lower() if i < len(toks) else None

    def take():
        nonlocal i
        if i >= len(toks):
            raise SigmaError(f"condition ends unexpectedly: {cond!r}")
        i += 1
        return toks[i - 1]

    def names(pattern: str) -> list[Matcher]:
        keys = list(selections) if pattern == "them" else [k for k in selections if fnmatch.fnmatch(k, pattern)]
        if not keys:
            raise SigmaError(f"no selection matches {pattern!r}")
        return [selections[k] for k in keys]

    def atom() -> Matcher:
        t = peek()
        if t == "(":
            take()
            m = expr()
            if take() != ")":
                raise SigmaError("missing ')'")
            return m
        if t == "not":
            take()
            inner = atom()
            return lambda f: not inner(f)
        if t in ("1 of", "all of"):
            take()
            ms = names(take())
            return (lambda f: any(m(f) for m in ms)) if t == "1 of" else (lambda f: all(m(f) for m in ms))
        name = take()
        if name not in selections:
            raise SigmaError(f"unknown selection {name!r}")
        return selections[name]

    def conj() -> Matcher:
        left = atom()
        while peek() == "and":
            take()
            right = atom()
            left = (lambda a, b: lambda f: a(f) and b(f))(left, right)
        return left

    def expr() -> Matcher:
        left = conj()
        while peek() == "or":
            take()
            right = conj()
            left = (lambda a, b: lambda f: a(f) or b(f))(left, right)
        return left

    m = expr()
    if i != len(toks):
        raise SigmaError(f"unexpected token {toks[i]!r}")
    return m


# ----------------------------------------------------------------- rule model
def _techniques(tags: list[str]) -> str:
    ids = [t.split(".", 1)[1].upper() for t in tags if re.match(r"attack\.t\d{4}", t)]
    return ", ".join(ids) or "-"


def _timespan(s: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", str(s).strip())
    if not m:
        raise SigmaError(f"bad timespan {s!r}")
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m[2]]: int(m[1])})


@dataclass
class Rule:
    id: str
    name: str
    title: str
    level: str
    tags: list[str]
    matcher: Matcher
    description: str = ""
    path: str = ""

    @property
    def alerting(self) -> bool:
        return self.level != "informational"


@dataclass
class Correlation:
    id: str
    name: str
    title: str
    level: str
    tags: list[str]
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: timedelta
    condition: dict
    path: str = ""

    @property
    def alerting(self) -> bool:
        return self.level != "informational"

    def satisfied(self, n: int) -> bool:
        ops = {"gt": n.__gt__, "gte": n.__ge__, "lt": n.__lt__, "lte": n.__le__, "eq": n.__eq__}
        return all(ops[k](v) for k, v in self.condition.items() if k in ops)


def parse(doc: dict, path: str = "") -> Rule | Correlation:
    for req in ("title", "id"):
        if req not in doc:
            raise SigmaError(f"{path}: missing '{req}'")
    name = doc.get("name", doc["id"])
    level = doc.get("level", "medium")
    if level not in LEVELS:
        raise SigmaError(f"{path}: bad level {level!r}")
    tags = doc.get("tags", [])
    if "correlation" in doc:
        c = doc["correlation"]
        ctype = c.get("type")
        if ctype not in ("event_count", "value_count", "temporal_ordered"):
            raise SigmaError(f"{path}: unsupported correlation type {ctype!r}")
        cond = c.get("condition", {})
        if ctype == "value_count" and "field" not in cond:
            raise SigmaError(f"{path}: value_count needs condition.field")
        return Correlation(doc["id"], name, doc["title"], level, tags, ctype, list(c["rules"]),
                           list(c.get("group-by", [])), _timespan(c["timespan"]), cond, path)
    det = dict(doc.get("detection") or {})
    if "condition" not in det:
        raise SigmaError(f"{path}: detection.condition missing")
    cond = det.pop("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    selections = {k: _selection(v) for k, v in det.items() if k != "timeframe"}
    return Rule(doc["id"], name, doc["title"], level, tags, compile_condition(cond, selections),
                doc.get("description", ""), path)


def load_rules(paths: Iterable[str]) -> tuple[list[Rule], list[Correlation]]:
    rules, corrs = [], []
    files: list[str] = []
    for p in paths:
        files += sorted(glob.glob(os.path.join(p, "**", "*.yml"), recursive=True)) if os.path.isdir(p) else [p]
    for f in files:
        with open(f) as fh:
            for doc in yaml.safe_load_all(fh):
                if doc:
                    obj = parse(doc, f)
                    (corrs if isinstance(obj, Correlation) else rules).append(obj)
    known = {r.name for r in rules} | {r.id for r in rules} | {c.name for c in corrs} | {c.id for c in corrs}
    for c in corrs:
        missing = [r for r in c.rules if r not in known]
        if missing:
            raise SigmaError(f"{c.path}: correlation references unknown rules {missing}")
    return rules, corrs


DEFAULT_RULES = os.path.join(os.path.dirname(__file__), "rules")


# ------------------------------------------------------------------- engine
@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    entity: str
    evidence: list[str] = field(default_factory=list)
    count: int = 1
    title: str = ""


class Engine:
    """Streaming evaluator. ``process`` returns only *new* alerts; repeats of an open
    alert within the suppression window update it (count, last_seen, evidence)."""

    def __init__(self, rules: list[Rule], correlations: list[Correlation],
                 suppress: timedelta = timedelta(minutes=30), max_evidence: int = 5):
        self.rules, self.correlations = rules, correlations
        self.suppress, self.max_evidence = suppress, max_evidence
        self._by_ref: dict[str, list[Correlation]] = defaultdict(list)
        for c in correlations:
            for r in c.rules:
                self._by_ref[r].append(c)
        self._windows: dict = defaultdict(deque)        # (corr, group) -> deque[(ts, value)]
        self._seen: dict = defaultdict(dict)            # temporal: (corr, group) -> {rule: ts}
        self._open: dict[tuple, Alert] = {}             # (rule, entity) -> open alert
        self.alerts: list[Alert] = []
        self.matches = 0

    @classmethod
    def default(cls, **kw) -> Engine:
        return cls(*load_rules([DEFAULT_RULES]), **kw)

    def _emit(self, name, title, level, tags, entity, ts, evidence, summary) -> Alert | None:
        key = (name, entity)
        a = self._open.get(key)
        if a and ts - a.last_seen <= self.suppress:
            a.count += 1
            a.last_seen = ts
            if evidence and len(a.evidence) < self.max_evidence:
                a.evidence.append(evidence)
            if evidence is None:      # correlations: keep the latest window summary
                a.summary = summary
            return None
        a = Alert(name, LEVELS[level], _techniques(tags), summary, ts, ts, entity,
                  [evidence] if evidence else [], 1, title)
        self._open[key] = a
        self.alerts.append(a)
        return a

    def _correlate(self, ref: str, f: Fields, ts: datetime, out: list[Alert]):
        for c in self._by_ref.get(ref, ()):
            group = tuple(f.get(g) for g in c.group_by)
            if any(g is None for g in group):
                continue
            key = (c.name, group)
            fired = False
            if c.type == "temporal_ordered":
                seen = self._seen[key]
                seen[ref] = ts
                times = [seen.get(r) for r in c.rules]
                if (all(t is not None for t in times) and times == sorted(times)
                        and times[-1] - times[0] <= c.timespan and ref == c.rules[-1]):
                    fired, n = True, len(c.rules)
                    self._seen[key] = {}
            else:
                win = self._windows[key]
                win.append((ts, f.get(c.condition.get("field")) if c.type == "value_count" else None))
                while win and ts - win[0][0] > c.timespan:
                    win.popleft()
                n = len({v for _, v in win if v is not None}) if c.type == "value_count" else len(win)
                fired = c.satisfied(n)
            if not fired:
                continue
            entity = ",".join(str(g) for g in group) or "-"
            unit = f"distinct {c.condition['field']} values" if c.type == "value_count" else "events"
            summary = (f"{c.title}: {' -> '.join(c.rules)} by {entity} within {c.timespan}"
                       if c.type == "temporal_ordered" else f"{c.title}: {n} {unit} from {entity} within {c.timespan}")
            if c.alerting:
                a = self._emit(c.name, c.title, c.level, c.tags, entity, ts, None, summary)
                if a:
                    out.append(a)
            # a firing correlation is itself an event that downstream correlations can use
            self._correlate(c.name, f, ts, out)

    def process(self, e: Event) -> list[Alert]:
        f = event_fields(e)
        out: list[Alert] = []
        for r in self.rules:
            if not r.matcher(f):
                continue
            self.matches += 1
            if r.alerting:
                entity = e.src_ip or e.user or "-"
                ev = str(e.detail.get("path") or e.detail.get("command") or e.detail.get("raw", ""))[:160]
                a = self._emit(r.name, r.title, r.level, r.tags, entity, e.ts, ev, f"{r.title} ({entity})")
                if a:
                    out.append(a)
            self._correlate(r.name, f, e.ts, out)
            if r.id != r.name:
                self._correlate(r.id, f, e.ts, out)
        return out

    def gc(self, now: datetime):
        """Drop correlation state that has aged out, keeping memory bounded on long-running streams."""
        horizon = max([c.timespan for c in self.correlations] + [self.suppress])
        for k in [k for k, w in self._windows.items() if not w or now - w[-1][0] > horizon]:
            del self._windows[k]
        for k in [k for k, s in self._seen.items() if not s or now - max(s.values()) > horizon]:
            del self._seen[k]
        for k in [k for k, a in self._open.items() if now - a.last_seen > self.suppress]:
            del self._open[k]

    def run(self, events: Iterable[Event]) -> list[Alert]:
        for e in sorted(events, key=lambda e: e.ts):
            self.process(e)
        for a in self.alerts:  # make repeat counts visible in batch summaries
            if a.count > 1 and a.summary.endswith(")"):
                a.summary = f"{a.summary} x{a.count}"
        return self.alerts
