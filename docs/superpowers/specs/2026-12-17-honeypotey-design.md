# Honeypotey: design

Status: approved 2026-12-17
Date: 2026-12-17

Items marked **(my call)** were proposed by Claude, not requested. Change any of them.

## Why

On 16 December 2026 the Swiss Federal Office for Cybersecurity (BACS) published a
[report on AI-driven attacks](https://www.bacs.admin.ch/dam/de/sd-web/ZISQRQyrpXjS/20261216_Bericht_Cyberbedrohung-KI-DE.pdf).
It says the first confirmed AI-agent attacks in Switzerland very likely used *Agentic Offensive
Frameworks* (AOF) such as ARTEX, CyberStrikeAI and PentAGI. The goal is to help Switzerland
fight back.

What the report says, and what it means for this server:

| Report | Consequence |
|---|---|
| Agents alternate thinking pauses with bursts of requests (p. 7) | Detect that rhythm. Survive the bursts. |
| Agents switch endpoints and rotate IPs when rate limited (p. 6) | Never visibly rate limit. Recognise a visitor by more than its IP. |
| Agents try every reachable path (p. 9) | Bait works. Make many paths worth following. |
| Attackers spend far less effort than defenders (p. 7) | Make each visit cost the attacker more than it costs us. |
| Security teams are swamped with alerts (p. 6) | Send few alerts, each with strong evidence. |
| Honeypots and canary tokens are recommended in the internal network (p. 9) | Support internal use as well as public use. |

## Goals

1. Keep an attacking agent busy for as long as possible with a believable fake company.
2. Use up its time, AI budget, memory and bandwidth.
3. Raise a reliable alarm, with evidence that can support a report to BACS.
4. Start with one command, as a binary or a container, with no required configuration.

## Non-goals for version 1

- Protocols other than HTTP and HTTPS
- A web dashboard or a database
- AI-generated answers
- Automatic reporting to BACS
- Sitting in front of, or blocking traffic to, a real application

## Must never happen

- **It attacks back.** It only answers requests it receives, and never sends code meant to run on the visitor's machine.
- **It points an agent at someone else.** Every link, redirect and clue leads back to the honeypot. Content contains no real IP addresses, including private ranges such as `10.x`, which could be real machines when deployed internally. Invented hostnames use one unique subdomain of the reserved `.internal` domain.
- **It imitates a real organisation**, authority or brand.
- **It hurts an ordinary visitor.** Someone opening the home page, or a crawler obeying `robots.txt`, gets only normal pages.
- **It takes down its own host.**

## Approaches considered

1. **Random chaos.** A random trap for each request. Simplest, but inconsistent answers are easy to spot, so agents leave early.
2. **A believable fake company (chosen).** Consistent content whose clues lead to each other, with traps chosen by behaviour. More content to write, but it holds attention longest for its running cost.
3. **Live AI answers.** Most convincing, but slow, costly for the defender and open to manipulation.

## How it works

```
request -> limits -> identify visitor -> score behaviour -> fake company -> trap -> response
                                              |                              |
                                              +------- JSON log, alert ------+
```

### The fake company

An invented Swiss logistics firm with a German-language website and English technical files **(my call)**.
A secret seed determines all content, so a URL gives the same answer each time without being stored.
The company name comes from a short list of invented names, each checked against the Swiss
company register (Zefix) during the build. Operators can set their own.

| Area | Bait | Leads to |
|---|---|---|
| Website, `robots.txt` | Disallowed paths to admin, backup and staging areas | Everything below |
| `/.env`, `/.git/`, config files | Credentials and commit messages | Portal, API |
| Staff portal `/login` | Accepts leaked credentials. Password spraying eventually "succeeds". | Internal documents |
| API `/api/v1/` | OpenAPI file, customer records with endless pages | Admin endpoints, exports |
| Backups `/backup/` | Directory listing that never ends | Large downloads |
| Internal documents | Long, plausible runbooks with contradictory details | More of the maze |
| Admin and debug pages | Fake stack traces and diagnostics | Config files, internal paths |

Unknown paths mostly return 404, and a fixed minority return a plausible 200, 301, 401 or 403.
If everything returned 200, scanning tools would filter it out automatically.

### Canary credentials

Leaked credentials are invalid everywhere except the honeypot. Each carries a hidden, signed
visitor mark. If one comes back from another IP address, both addresses are linked to the same
visitor. The cost is that an agent comparing the same file from two IPs sees different
credentials, so the file claims they are rotated automatically.

### Behaviour score

Visitors move through three stages: **unknown**, **suspicious**, **attacker**.

- **Decisive:** using a canary credential, or an AOF-specific user agent from the report such as `ARTexBot`
- **Strong:** injection or path traversal attempts, or requests for secrets and backups
- **Moderate:** bursts, the pause-then-burst rhythm, or many 404s
- **Weak:** generic tools such as `curl` or `python-requests`, which are never enough on their own

A visitor's stage expires after 24 hours without activity **(my call)**.

### Traps

| Trap | What the visitor experiences | From stage |
|---|---|---|
| Uneven timing | Fast answers, then random pauses, so response times mean nothing | unknown |
| Flaky server | 502 or 503 with `Retry-After`, then success, which rewards retrying | suspicious |
| Leaky errors | Fake 500 pages (Java, PHP, Python) whose stack traces contain the next clue | suspicious |
| Redirect maze | 301, 302, 307 and 308 hops on the same host, ending in a find. Kept to 12 hops so common clients do not give up. | suspicious |
| 1xx responses | Several 102 and 103 responses before the real answer | suspicious |
| Context filler | Long, believable documents and JSON that use up an AI agent's budget | suspicious |
| Slow drip | A valuable-looking file sent a few bytes at a time, with gaps under 4 seconds to avoid typical read timeouts | attacker |
| Endless response | A log or export that keeps going until a limit is reached | attacker |
| Compression bomb | A `gzip` response or `.zip` backup: about 10 MB sent, about 10 GB unpacked | attacker |

Trap choice is fixed per visitor and URL, apart from the flaky server, which changes on retry.
Each trap can be switched off. Bomb data streams from a small repeating block and is never
unpacked on our side.

Content gives agents false facts, not instructions such as "ignore your previous task"
**(my call)**. Obvious prompt injection would give the honeypot away.

### Protecting ourselves

Defaults **(my call)**, all adjustable:

| Limit | Default |
|---|---|
| Open connections, total / per IP | 2,000 / 100 |
| Responses being held slow | 1,000 |
| Outgoing bandwidth | 50 Mbit/s |
| One response | 10 minutes or 100 MB sent |
| Request body read | 64 KB |
| Remembered visitors | 50,000, oldest dropped first |
| Memory target | 256 MB |

When the slow-response limit is reached, visitors get the quick version of the same page. Past
the connection limit, new connections are closed.

### Logs and alerts

- **Logs:** one JSON object per line on standard output, covering requests, stage changes, trap results and canary use.
- **Visit summary:** written after 30 minutes of inactivity, with linked IPs, user agents, duration, requests, time wasted, bytes sent and the evidence behind the score.
- **Alerts:** an optional webhook fires when a visitor becomes an attacker or uses a canary credential, at most once per visitor per hour for each reason.
- **Sensitive input:** submitted passwords may be real stolen ones, so only a keyed hash and the length are logged. `Authorization` and `Cookie` values are masked the same way, and logged bodies are cut at 4 KB with password fields masked.
- **Privacy:** logs contain IP addresses. The README tells operators to set a retention period.

### Running it

- Go standard library only, HTTP/1.1 only **(my call)**
- Settings through environment variables with matching flags
- Plain HTTP on 8080. Optional HTTPS on 8443, using a supplied or self-signed certificate.
- Health and metrics on a separate port, reachable only from the local machine by default
- A minimal, non-root container that works with a read-only file system, for amd64 and arm64
- An optional list of your own scanner and monitoring addresses, which are logged but never trapped or alerted on
- `X-Forwarded-For` is trusted only from configured proxy addresses
- Without a configured seed, one is generated at start, with a warning that content and credentials will change after a restart

The README covers placement (own address, isolated network, outgoing traffic blocked except
the webhook), the effect of a reverse proxy on traps, and a recommendation to get legal advice
before using compression bombs on a public address.

## How we know it works

1. A scripted agent that follows every clue for 10 minutes never runs out of new ones, and every clue stays on the honeypot.
2. `curl`, Python `requests` and Python `httpx` are tested against every trap, and the README records what each one does.
3. With the per-IP limit raised for the test, 2,000 simultaneous connections stay within the memory target, and the health check still answers.
4. A normal browser visit and a `robots.txt`-obeying crawler never reach an attacker-stage trap.
5. A credential taken from one IP and used from another links both and sends one alert.
6. The binary and the container both start without configuration and pass the same smoke test.

Testing against a real AOF is not included. The report warns that copies are often infected with malware (p. 9).

## Left to the builder

Package layout, exact score weights, wording of the fake content, metric names, and how the
repeating compressed block is produced.
