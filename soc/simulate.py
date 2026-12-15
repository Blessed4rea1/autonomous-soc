"""Generate a realistic synthetic lab dataset (benign traffic + injected attacks)
so the pipeline can be demonstrated and tested without real production logs."""
from __future__ import annotations

import os
import random
from datetime import datetime, timedelta

USERS = ["alice", "bob", "carol", "dave", "deploy"]
PATHS = ["/", "/login", "/products", "/products/42", "/cart", "/api/v1/items", "/static/app.js"]


def _sys(ts: datetime) -> str:
    return ts.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1)


def _web(ts: datetime, ip, method, path, status, ua="Mozilla/5.0") -> str:
    return (f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" '
            f'{status} {random.randint(200, 9000)} "-" "{ua}"')


def generate(outdir: str, seed: int = 7) -> dict:
    random.seed(seed)
    os.makedirs(outdir, exist_ok=True)
    t0 = datetime(datetime.now().year, 3, 14, 9, 0, 0)
    auth, web = [], []
    pid = 1000
    # Benign activity
    for i in range(300):
        ts = t0 + timedelta(seconds=i * 37)
        ip = f"10.0.0.{random.randint(2, 40)}"
        pid += 1
        if random.random() < 0.15:
            auth.append(f"{_sys(ts)} web01 sshd[{pid}]: Accepted publickey for {random.choice(USERS)} from {ip} port 52{i % 100:02d} ssh2")
        web.append(_web(ts, ip, "GET", random.choice(PATHS), random.choice([200] * 9 + [304])))
    # Attack 1: brute force + spraying, ending in a successful login
    atk = "203.0.113.66"
    for i in range(40):
        ts = t0 + timedelta(hours=1, seconds=i * 3)
        pid += 1
        auth.append(f"{_sys(ts)} web01 sshd[{pid}]: Failed password for {'invalid user ' if i % 3 else ''}{random.choice(USERS + ['admin', 'root', 'oracle', 'test'])} from {atk} port 4{i:04d} ssh2")
    auth.append(f"{_sys(t0 + timedelta(hours=1, minutes=3))} web01 sshd[{pid + 1}]: Accepted password for deploy from {atk} port 40999 ssh2")
    auth.append(f"{_sys(t0 + timedelta(hours=1, minutes=4))} web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow")
    # Attack 2: web scanner probing for SQLi / traversal / XSS / hidden paths
    scn = "198.51.100.23"
    probes = ["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1 UNION SELECT username,password FROM users",
              "/download?file=../../../../etc/passwd", "/search?q=<script>alert(1)</script>"]
    for i in range(60):
        ts = t0 + timedelta(hours=2, seconds=i)
        path = probes[i % 4] if i < 8 else f"/{random.choice(['admin', 'backup', '.git', 'wp-admin', 'phpmyadmin'])}{i}"
        web.append(_web(ts, scn, "GET", path, 404 if i >= 8 else 500, "sqlmap/1.7.2#stable"))
    web.sort(key=lambda l: l.split("[")[1][:20])
    paths = {"auth": os.path.join(outdir, "auth.log"), "web": os.path.join(outdir, "access.log"),
             "sshd": os.path.join(outdir, "sshd_config"), "deps": os.path.join(outdir, "requirements.txt")}
    with open(paths["auth"], "w") as f:
        f.write("\n".join(auth) + "\n")
    with open(paths["web"], "w") as f:
        f.write("\n".join(web) + "\n")
    with open(paths["sshd"], "w") as f:
        f.write("Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\nMaxAuthTries 10\n")
    with open(paths["deps"], "w") as f:
        f.write("flask==2.2.2\nrequests==2.31.0\njinja2==3.1.4\nnumpy\n")
    return paths
