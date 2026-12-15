"""Real-time mode: follow log files like ``tail -F``, detect as lines arrive, route alerts.

* ``Follower``      polls files, survives log rotation (inode change) and truncation
* ``Pipeline``      line -> parser -> Sigma engine (stateful correlations) -> sinks
* sinks             JSON Lines (file/stdout), webhook (generic or Slack format, retries
                    with exponential backoff), Prometheus metrics endpoint
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.request
from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .parsers import parse_auth_line, parse_web_line, sniff
from .sigma import Alert, Engine

LINE_PARSERS = {"auth": parse_auth_line, "web": parse_web_line}


class Follower:
    """Poll-based ``tail -F`` over several files."""

    def __init__(self, paths: list[str], from_start: bool = False):
        self.paths = paths
        self._state: dict = {}  # path -> (fh, inode)
        self.from_start = from_start

    def _open(self, path: str, at_end: bool):
        try:
            fh = open(path, "rb")  # binary: byte offsets are exact (text-mode tell() is opaque)
        except FileNotFoundError:
            return None
        if at_end:
            fh.seek(0, os.SEEK_END)
        self._state[path] = (fh, os.fstat(fh.fileno()).st_ino)
        return fh

    def poll(self) -> list[tuple[str, str]]:
        out = []
        for path in self.paths:
            st = self._state.get(path)
            if st is None:
                fh = self._open(path, at_end=not self.from_start)
                if fh is None:
                    continue
                st = self._state[path]
            fh, inode = st
            try:
                disk = os.stat(path)
            except FileNotFoundError:
                disk = None
            rotated = disk is not None and disk.st_ino != inode
            if disk is not None and not rotated and fh.tell() > disk.st_size:  # truncated in place
                fh.seek(0)
            out += self._drain(path, fh)
            if rotated:  # old file drained above; continue with the new one from its start
                fh.close()
                new = self._open(path, at_end=False)
                if new is not None:
                    out += self._drain(path, new)
        return out

    @staticmethod
    def _drain(path, fh) -> list[tuple[str, str]]:
        out = []
        while raw := fh.readline():
            if not raw.endswith(b"\n"):  # partial write: leave it for the next poll
                fh.seek(-len(raw), os.SEEK_CUR)
                break
            out.append((path, raw.decode("utf-8", errors="replace")))
        return out

    def close(self):
        for fh, _ in self._state.values():
            fh.close()


# --------------------------------------------------------------------- sinks
def _alert_dict(a: Alert) -> dict:
    d = asdict(a)
    d["first_seen"], d["last_seen"] = a.first_seen.isoformat(), a.last_seen.isoformat()
    return d


class JsonlSink:
    def __init__(self, path: str | None = None):
        self.fh = open(path, "a") if path else sys.stdout

    def __call__(self, a: Alert):
        self.fh.write(json.dumps(_alert_dict(a)) + "\n")
        self.fh.flush()


class WebhookSink:
    """POST each alert as JSON. ``fmt="slack"`` sends a Slack-compatible ``{"text": ...}`` body.
    Transient failures are retried with exponential backoff, and an alert is never lost silently:
    failures are counted and reported to stderr."""

    def __init__(self, url: str, fmt: str = "generic", retries: int = 3, backoff: float = 0.5,
                 timeout: float = 5.0):
        self.url, self.fmt, self.retries, self.backoff, self.timeout = url, fmt, retries, backoff, timeout
        self.sent = self.failed = 0

    def _body(self, a: Alert) -> bytes:
        if self.fmt == "slack":
            icon = {"critical": ":rotating_light:", "high": ":red_circle:", "medium": ":large_orange_circle:"}
            return json.dumps({"text": f"{icon.get(a.severity, ':white_circle:')} *{a.severity.upper()}* "
                                       f"`{a.rule}` {a.summary} (MITRE {a.mitre})"}).encode()
        return json.dumps(_alert_dict(a)).encode()

    def __call__(self, a: Alert):
        req = urllib.request.Request(self.url, self._body(a), {"Content-Type": "application/json"})
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    if r.status < 300:
                        self.sent += 1
                        return
            except OSError as exc:
                err = exc
            else:
                err = RuntimeError(f"HTTP {r.status}")
            if attempt < self.retries:
                time.sleep(self.backoff * 2 ** attempt)
        self.failed += 1
        print(f"[soc] webhook delivery failed after {self.retries + 1} attempts: {err}", file=sys.stderr)


class Metrics:
    """Prometheus text-format counters, served on /metrics by ``serve``."""

    def __init__(self):
        self.lock = threading.Lock()
        self.events: dict = defaultdict(int)
        self.alerts: dict = defaultdict(int)
        self.unparsed = 0
        self.last_event_ts = 0.0

    def render(self) -> str:
        with self.lock:
            lines = ["# HELP soc_events_total Parsed log events", "# TYPE soc_events_total counter"]
            lines += [f'soc_events_total{{source="{s}"}} {n}' for s, n in sorted(self.events.items())]
            lines += ["# HELP soc_alerts_total Alerts raised", "# TYPE soc_alerts_total counter"]
            lines += [f'soc_alerts_total{{rule="{r}",severity="{sv}"}} {n}'
                      for (r, sv), n in sorted(self.alerts.items())]
            lines += ["# HELP soc_unparsed_lines_total Lines no parser recognised",
                      "# TYPE soc_unparsed_lines_total counter", f"soc_unparsed_lines_total {self.unparsed}",
                      "# HELP soc_last_event_timestamp_seconds Timestamp of the newest event",
                      "# TYPE soc_last_event_timestamp_seconds gauge",
                      f"soc_last_event_timestamp_seconds {self.last_event_ts:.0f}"]
        return "\n".join(lines) + "\n"

    def serve(self, port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer:
        metrics = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path not in ("/metrics", "/healthz"):
                    self.send_error(404)
                    return
                body = (metrics.render() if self.path == "/metrics" else "ok\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer((host, port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv


# ------------------------------------------------------------------ pipeline
class Pipeline:
    def __init__(self, engine: Engine | None = None, sinks: list[Callable[[Alert], None]] | None = None,
                 metrics: Metrics | None = None, kinds: dict | None = None):
        self.engine = engine or Engine.default()
        self.sinks = sinks or []
        self.metrics = metrics or Metrics()
        self.kinds = kinds or {}
        self._n = 0

    def feed(self, path: str, line: str) -> list[Alert]:
        kind = self.kinds.get(path) or sniff(path)
        parser = LINE_PARSERS.get(kind)
        e = parser(line) if parser else None
        if e is None:
            with self.metrics.lock:
                self.metrics.unparsed += 1
            return []
        alerts = self.engine.process(e)
        with self.metrics.lock:
            self.metrics.events[e.source] += 1
            self.metrics.last_event_ts = max(self.metrics.last_event_ts, e.ts.timestamp())
            for a in alerts:
                self.metrics.alerts[(a.rule, a.severity)] += 1
        for a in alerts:
            for sink in self.sinks:
                sink(a)
        self._n += 1
        if self._n % 10_000 == 0:
            self.engine.gc(e.ts)
        return alerts

    def watch(self, follower: Follower, interval: float = 0.5, stop: threading.Event | None = None):
        stop = stop or threading.Event()
        try:
            while not stop.is_set():
                for path, line in follower.poll():
                    self.feed(path, line)
                stop.wait(interval)
        finally:
            follower.close()
