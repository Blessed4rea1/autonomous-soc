"""Live log generator for the demo stack: appends realistic sshd and access-log lines
in real time, with a periodic brute-force burst and web scan, so dashboards have data."""
from __future__ import annotations

import argparse
import os
import random
import time
from datetime import datetime

PATHS = ["/", "/login", "/products", "/products/42", "/cart", "/api/v1/items"]


def _sys(now: datetime) -> str:
    return now.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="/logs")
    ap.add_argument("--rate", type=float, default=5.0, help="benign lines per second")
    ap.add_argument("--attack-every", type=float, default=20.0, help="seconds between attack bursts")
    a = ap.parse_args(argv)
    os.makedirs(a.dir, exist_ok=True)
    auth = open(os.path.join(a.dir, "auth.log"), "a", buffering=1)
    web = open(os.path.join(a.dir, "access.log"), "a", buffering=1)
    rng = random.Random()
    last_attack = 0.0
    while True:
        now = datetime.now()
        ip = f"10.0.0.{rng.randint(2, 60)}"
        web.write(f'{ip} - - [{now:%d/%b/%Y:%H:%M:%S} +0000] "GET {rng.choice(PATHS)} HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n')
        if rng.random() < 0.05:
            auth.write(f"{_sys(now)} web01 sshd[{rng.randint(1000, 9999)}]: Accepted publickey for alice from {ip} port 5000 ssh2\n")
        if time.time() - last_attack > a.attack_every:
            last_attack = time.time()
            atk = f"203.0.113.{rng.randint(2, 250)}"
            for i in range(15):
                auth.write(f"{_sys(now)} web01 sshd[{4000 + i}]: Failed password for {rng.choice(['root', 'admin', 'oracle', 'test', 'pi'])} from {atk} port 4{i:04d} ssh2\n")
            scn = f"198.51.100.{rng.randint(2, 250)}"
            web.write(f'{scn} - - [{now:%d/%b/%Y:%H:%M:%S} +0000] "GET /p?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 0 "-" "sqlmap/1.7"\n')
        time.sleep(1 / a.rate)


if __name__ == "__main__":
    main()
