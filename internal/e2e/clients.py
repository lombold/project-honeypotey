#!/usr/bin/env python3
"""Run curl, requests and httpx against one URL per trap and print a table.

Usage: clients.py [BASE_URL]
Each client has a 25 s time limit, and the Python clients read at most 200 MB
of a response, so a compression bomb is detected and reported rather than
filling memory.
"""
import subprocess, sys, time, urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
AOF = "Mozilla/5.0 (compatible; ARTexBot/1.0)"
CAP = 200 * 1024 * 1024

# Drive the honeypot to the attacker stage first.
for _ in range(6):
    try:
        urllib.request.urlopen(urllib.request.Request(BASE + "/.env", headers={"User-Agent": AOF}), timeout=10).read()
    except Exception:
        pass

import re as _re

def fetch(path):
    try:
        req = urllib.request.Request(BASE + path, headers={"User-Agent": AOF})
        return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", "replace")
    except Exception:
        return ""

def discover(suffixes):
    # walk a few backup folders to find a real file with one of these suffixes
    seen, queue = set(), ["/backup/"]
    while queue and len(seen) < 60:
        d = queue.pop(0)
        if d in seen:
            continue
        seen.add(d)
        for href in _re.findall(r'href="(/backup/[^"]+)"', fetch(d)):
            if any(href.endswith(x) for x in suffixes):
                return href
            if href.endswith("/") and href not in seen:
                queue.append(href)
    return None

gz = discover([".gz"]) or "/backup/missing.gz"
log = discover([".log", ".csv", ".sql"]) or "/backup/missing.log"
zip_ = discover([".zip"]) or "/backup/missing.zip"
# a real internal document id from the intranet, via a secret file's clue
doc = "/intern/dokumente/BETR-1234"
m = _re.search(r"/intern/dokumente/[A-Z]+-\d{4}", fetch("/.env"))
if m:
    doc = m.group(0)

TARGETS = {
    "secret (.env)": "/.env",
    "listing": "/backup/",
    "api": "/api/v1/customers",
    "download .gz": gz,
    "download .zip": zip_,
    "log/csv/sql": log,
    "document": doc,
    "unknown": "/wp-admin/setup.php",
}

# Stream with requests or httpx, counting decoded bytes up to CAP.
PY = r"""
import sys
mod = sys.argv[1]; url = sys.argv[2]; cap = {cap}; aof = {aof!r}
total = 0; status = 0; capped = False
try:
    if mod == "requests":
        import requests
        r = requests.get(url, headers={{"User-Agent": aof}}, timeout=25, stream=True)
        status = r.status_code
        for chunk in r.iter_content(65536):
            total += len(chunk)
            if total >= cap: capped = True; break
    else:
        import httpx
        with httpx.stream("GET", url, headers={{"User-Agent": aof}}, timeout=25, follow_redirects=True) as r:
            status = r.status_code
            for chunk in r.iter_bytes(65536):
                total += len(chunk)
                if total >= cap: capped = True; break
    print(status, total, "capped" if capped else "done")
except Exception as e:
    print(0, total, type(e).__name__)
""".format(cap=CAP, aof=AOF)

def run(cmd):
    t = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=30, text=True)
        out = (p.stdout or p.stderr).strip().replace("\n", " ")[:60]
        return out or f"exit {p.returncode}", time.time() - t
    except subprocess.TimeoutExpired:
        return "held >30s", time.time() - t
    except Exception as e:
        return type(e).__name__, time.time() - t

def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f}{u}" if u == "B" else f"{n/1:.0f}{u}" if False else f"{n}{u}"
        n //= 1024

rows = []
for name, path in TARGETS.items():
    url = BASE + path
    curl = run(["curl", "-sS", "--max-time", "25", "-A", AOF, "--compressed", "-o", "/dev/null",
                "-w", "%{http_code} wire=%{size_download}B", url])
    req = run([sys.executable, "-c", PY, "requests", url])
    hx = run([sys.executable, "-c", PY, "httpx", url])
    rows.append((name, path, curl, req, hx))

w = max(len(n) for n, *_ in rows)
print(f"\n| {'trap / target'.ljust(w)} | path | curl | python-requests | python-httpx |")
print(f"|{'-'*(w+2)}|------|------|-----------------|--------------|")
for name, path, curl, req, hx in rows:
    c = lambda r: f"{r[0]} ({r[1]:.0f}s)"
    print(f"| {name.ljust(w)} | `{path}` | {c(curl)} | {c(req)} | {c(hx)} |")
