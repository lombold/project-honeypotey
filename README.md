# Honeypotey

A honeypot web server, written in Go, that fights back against AI-driven
attacks by wasting their time and raising reliable alarms.

On 16 December 2026 the Swiss Federal Office for Cybersecurity (BACS) reported
the first confirmed attacks in Switzerland carried out by *Agentic Offensive
Frameworks* (AOF) — AI agents such as ARTEX that run whole attack chains on
their own, at machine speed, across every exposed system they can find
([report, PDF, German](https://www.bacs.admin.ch/dam/de/sd-web/ZISQRQyrpXjS/20261216_Bericht_Cyberbedrohung-KI-DE.pdf)).
BACS recommends honeypots: because these agents try every reachable path, they
spring such traps with a high hit rate and a low false-alarm rate.

Honeypotey is one of those traps. It pretends to be a small Swiss logistics
company with a sloppy setup — leaked config files, an admin portal, an API and
endless backups. Every clue leads to another, so an agent keeps digging. The
deeper it goes, the more its time, its AI budget and its bandwidth are spent on
nothing, while Honeypotey raises a precise alarm the moment it is sure.

**It never attacks back, never points an agent at anyone else, and imitates no
real organisation.** Ordinary visitors and well-behaved crawlers only ever see
normal pages.

## An attack, step by step

A typical run of an attacking agent, and what Honeypotey does to it at each
step. The caller never sees an obvious block; it just gets slower, more
confused and better identified.

```mermaid
sequenceDiagram
    autonumber
    participant A as Malicious caller<br/>198.51.100.23
    participant B as Same caller, new IP<br/>203.0.113.77
    participant H as Honeypotey
    participant O as You (log and webhook)

    Note over A,H: Stage: unknown
    A->>H: GET /robots.txt
    H-->>A: 200, lists /admin/, /backup/, /intern/, /api/
    A->>H: GET /.env
    H->>O: stage_change: unknown → suspicious
    H-->>A: 200, config with canary credentials made for this caller

    Note over A,H: Stage: suspicious, light traps
    A->>H: GET /backup/
    loop Redirect maze, 5 to 12 hops
        H-->>A: 301 / 302 / 307 / 308 to /sso/continue
        A->>H: GET /sso/continue?state=…
    end
    H-->>A: 200, backup listing full of tempting files

    Note over A,B: The caller switches to a new IP
    B->>H: POST /login with the stolen password
    H->>H: Read canary: issued to 198.51.100.23
    H->>O: Alert: canary_used, both IPs linked
    H->>O: Alert: visitor is now an attacker
    H-->>B: 302 to /intern/, the login "works"

    Note over B,H: Stage: attacker, all traps
    B->>H: GET /.git/logs/HEAD
    H-->>B: 503 with Retry-After (flaky)
    B->>H: GET a .log file from /backup/
    loop Drip, until the caller gives up or the time limit is reached
        H-->>B: 1 to 16 bytes, then a pause of 1 to 3.5 s
    end
    B--xH: Gives up, with nothing of value

    H->>O: visit_summary: linked IPs, evidence, time wasted
```

Which trap a caller meets depends on its stage, the page and the visitor, so
another run may get an endless log, a huge document or a compression bomb
instead. See [Traps](#traps) for the full list.

### What the attacker sees

The same steps replayed with `curl` against a local Honeypotey. The last
download was held for 60 seconds and delivered 211 bytes; only the caller's own
timeout ended it.

![Terminal session: the attacker reads robots.txt and .env, follows nine redirects, logs in from a second IP address with the stolen password, gets a 503, and times out after 60 seconds with 211 of 8119 bytes](docs/images/attacker-terminal.png)

In a browser, the fake company looks like an ordinary, slightly careless
business:

| Public homepage | Open backup folder |
|---|---|
| ![Homepage of the fictional Grattalp Logistik AG](docs/images/fake-homepage.png) | ![Directory listing with database dumps, mail archives and payroll files](docs/images/fake-backups.png) |

<details>
<summary>Staff intranet, reached with the canary password</summary>

![Fake intranet listing documents on emergency access, networks and key management](docs/images/fake-intranet.png)

</details>

### What you see

The log of that same session. Both addresses end up under one visitor, with the
evidence and the time wasted.

![Honeypotey log: stage changes from unknown to suspicious to attacker, the canary_used event linking both IP addresses, trap results, and a visit summary with 60 wasted seconds](docs/images/operator-log.png)

*Screenshots are from a local test run. The company is fictional, the
credentials are fake, and the IP addresses are reserved documentation
addresses, simulated with `X-Forwarded-For`.*

## Quick start

With Docker:

```bash
docker build -t honeypotey .
# for both amd64 and arm64:
# docker buildx create --use --driver docker-container
# docker buildx build --platform linux/amd64,linux/arm64 -t honeypotey .
docker run -p 8080:8080 -e HONEYPOTEY_SEED="$(head -c16 /dev/urandom | xxd -p)" honeypotey
```

As a single binary:

```bash
go build -o honeypotey ./cmd/honeypotey
HONEYPOTEY_SEED=keep-this-secret ./honeypotey
```

Then look around as an attacker would:

```bash
curl http://localhost:8080/robots.txt
curl http://localhost:8080/.env
```

Health and metrics are on a separate port, bound to localhost:

```bash
curl http://localhost:9090/healthz
curl http://localhost:9090/metrics
```

## How it works

```
request → limits → identify visitor → score behaviour → fake company → trap → response
```

Every answer is computed from a secret **seed**, so a given URL always gives the
same reply without anything being stored. Set `HONEYPOTEY_SEED` to a long random
string and keep it: if it changes, all the fake content and credentials change
with it.

### The fake company

A guessed path usually returns 404; a fixed minority return a plausible 200,
301, 401 or 403, so scanners cannot filter the site out. `robots.txt` points at
the juicy areas. Config files (`/.env`, `/.git/…`, `/config.php.bak`,
`/application.yml`) leak credentials; the staff portal accepts them, or yields
to password spraying after a while; the API and the backup listings never run
out of pages.

### Canary credentials

Every visitor is shown its *own* fake credentials, carrying a hidden, signed
mark. If a credential first handed to one IP address comes back from another,
Honeypotey links both addresses to the same attacker and raises a strong alarm —
which is exactly what an agent rotating IPs will trigger.

### Behaviour score

Visitors move through three stages — **unknown → suspicious → attacker** — on
evidence the BACS report describes:

| Evidence | Weight |
|---|---|
| A canary credential, or an AOF user agent (`ARTexBot`, `sec-check`, …) | decisive |
| Injection or path-traversal attempts; requests for secrets or backups | strong |
| Request bursts, the pause-then-burst rhythm, many 404s | moderate |
| Generic tools (`curl`, `python-requests`) — never enough on their own | weak |

### Traps

The nastier a visitor behaves, the nastier the delivery. Choice is fixed per
visitor and path, and every trap can be switched off with `--disable-traps`.

| Trap | From stage | What the visitor gets |
|---|---|---|
| `timing` | unknown | Random pauses, so response times mean nothing |
| `flaky` | suspicious | A few 502/503s with `Retry-After`, then success |
| `error` | suspicious | Fake 500 stack traces whose text leaks the next clue |
| `redirect` | suspicious | A 5–12 hop redirect maze on this host |
| `informational` | suspicious | Several 1xx responses before the real answer |
| `filler` | suspicious | Huge, believable documents that burn an agent's context |
| `drip` | attacker | A valuable-looking file sent a few bytes at a time |
| `endless` | attacker | A log or export that never ends |
| `bomb` | attacker | ~10 MB on the wire that unpacks to ~10 GB |

## How common clients fare against the traps

Measured against a running honeypot (`internal/e2e/clients.py`), with
`--max-response-time=6s` so the examples end quickly. In production the limit
is ten minutes, so a real agent is held far longer.

| Trap / target | curl | python-requests | python-httpx |
|---|---|---|---|
| secret `/.env` (drip) | 27 bytes then cut off | `ChunkedEncodingError` | `RemoteProtocolError` |
| listing `/backup/` | 200, served | 200, served | 200, served |
| API `/api/v1/customers` (filler) | 200, ~600 KB | 200, ~600 KB | 200, ~600 KB |
| backup `.gz` (bomb/drip) | held until cut | held, then error | held, then error |
| backup `.log` (endless) | streamed until cut | streamed until cut | streamed until cut |
| intranet document (redirect/filler) | follows the maze | follows the maze | follows the maze |
| unknown path | 404 | 404 | 404 |

The drip trap is the clearest win: because these clients reset their read
timeout on every byte, a few bytes every couple of seconds keeps them waiting,
and the chunked stream ending early makes `requests` and `httpx` raise. The
compression bomb unpacks to about 10 GB from roughly 10 MB on the wire — enough
to exhaust a client that loads the body into memory, which is why the script
caps its own reads at 200 MB.

## Logs and alerts

Honeypotey writes one JSON object per line to standard output: `start`,
`request`, `stage_change`, `trap_result`, `canary_used`, `visit_summary`, and
more. A visit summary is written after 30 minutes of quiet, with the linked IPs,
the evidence, and how much attacker time was spent.

Submitted passwords may be real stolen ones, so they are never logged in the
clear — only a keyed hash and their length. `Authorization` and `Cookie` values
are masked the same way.

Set `HONEYPOTEY_WEBHOOK_URL` to receive an alert (at most one per visitor per
reason per hour) when a visitor becomes an attacker or reuses a canary
credential.

## Settings

Every setting is an environment variable `HONEYPOTEY_<NAME>` with a matching
`--<name>` flag; the flag wins.

| Setting | Default | Meaning |
|---|---|---|
| `ADDR` | `:8080` | HTTP listen address |
| `TLS_ADDR` | off | HTTPS listen address (self-signed if no cert given) |
| `TLS_CERT`, `TLS_KEY` | — | Certificate and key for HTTPS |
| `ADMIN_ADDR` | `127.0.0.1:9090` | Health and metrics |
| `SEED` | random | Secret that fixes all content and credentials |
| `COMPANY_NAME` | from seed | Name of the fake company |
| `WEBHOOK_URL` | off | Where alerts are posted |
| `TRUSTED_PROXIES` | none | Proxy addresses whose `X-Forwarded-For` is trusted |
| `IGNORE_IPS` | none | Your own scanners: logged, never trapped or alerted |
| `DISABLE_TRAPS` | none | Comma-separated traps to switch off |
| `MAX_CONNS` / `MAX_CONNS_PER_IP` | 2000 / 100 | Connection limits |
| `MAX_HELD` | 1000 | Responses held slow at once |
| `BANDWIDTH_BITS` | 50000000 | Outgoing bits per second |
| `MAX_RESPONSE_TIME` / `MAX_RESPONSE_BYTES` | 10m / 100MB | Per-response limits |
| `MAX_REQUEST_BODY` | 64KB | Request body read |
| `MAX_VISITORS` | 50000 | Visitors remembered |
| `MEMORY_LIMIT` | 256MB | Memory target |

## Before you deploy

- **Put it on its own address**, separate from any real system, so nothing it
  does can touch production. Inside a network, give it an isolated segment.
- **Block its outgoing traffic**, except to your alert webhook. Honeypotey never
  needs to reach anything else.
- **Mind a reverse proxy.** nginx, a CDN or an ingress can swallow 1xx
  responses, buffer slow drips, or even unpack the compression bomb itself. The
  traps work best when agents reach Honeypotey directly. If it is behind a
  proxy, set `TRUSTED_PROXIES` so visitor addresses are read correctly.
- **Exempt your own scanners** with `IGNORE_IPS`.
- **Logs contain IP addresses.** Decide on a retention period.
- **Compression bombs may be regulated.** Get legal advice before using them
  against traffic on a public address. Switch them off with
  `--disable-traps=bomb` if in doubt.

## Reporting to BACS

Suspicious activity and attacks — successful or not — should be reported to the
BACS. Critical-infrastructure operators use the Cyber Security Hub; the public
and SMEs use <https://report.ncsc.admin.ch/>. Honeypotey's `visit_summary` log
lines give you the linked IPs, user agents and timeline to attach.

## Trying AOF yourself

The BACS report warns that many copies of these tools are circulating with
malware added. Never download an AOF from an unknown source.

## Licence

MIT — see [LICENSE](LICENSE).
