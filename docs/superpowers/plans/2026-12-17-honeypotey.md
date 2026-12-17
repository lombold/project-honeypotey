# Honeypotey Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Go HTTP honeypot that keeps AI attack agents (AOF) busy inside a fake Swiss company, makes their visit expensive, and raises reliable alarms.

**Architecture:** One process. Each request passes through limits, visitor identification, behaviour scoring, a seeded fake company that renders a page, and a trap that decides how that page is delivered. Content is computed from a seed, so nothing is stored except a bounded in-memory visitor table.

**Tech Stack:** Go 1.27, standard library only. Docker multi-stage build onto `scratch`.

**Spec:** `docs/superpowers/specs/2026-12-17-honeypotey-design.md`

## Global Constraints

- Module path `github.com/lombold/project-honeypotey`. No third-party Go modules.
- HTTP/1.1 only. Ports: 8080 HTTP, 8443 HTTPS (optional), 127.0.0.1:9090 health and metrics.
- Every setting is `HONEYPOTEY_<NAME>` with a matching `--<name>` flag. The flag wins. Everything has a default.
- Defaults: 2,000 connections, 100 per IP, 1,000 held responses, 50 Mbit/s out, 10 minutes or 100 MB per response, 64 KB request body, 50,000 visitors, 256 MB memory target, 24 h stage expiry, 30 min visit idle, 4 KB logged body.
- Content never contains an IP address, an absolute URL, or a hostname outside `*.<slug>-<4 hex>.internal`. `Location` headers are always relative.
- Never send content meant to run on the visitor's machine, and never write instructions aimed at an AI.
- Website text in German; technical files in English.
- IPv6 visitors are identified and limited by their /64.
- All waiting goes through an injected `Sleep func(context.Context, time.Duration) error`, so tests run fast.
- Commit after each task. End commit messages with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Client disconnects mid-trap:** the held slot and goroutine are released within one second (Task 7).
2. **Client connects but never reads:** the response is dropped after a 30 s stalled write (Task 8).
3. **Behind a trusted proxy:** all visitors arrive from one address, so the per-IP connection limit must not apply to it (Task 2).
4. **Odd requests** (`HEAD`, `OPTIONS *`, `CONNECT`, `GET http://other.example/`): a quick, bodiless or ordinary answer, and never an outgoing connection (Task 9).
5. **Hostile bytes** (invalid UTF-8, newlines in headers, 8 KB paths): each log entry stays one valid JSON line (Task 6).

## File Structure

| Path | Responsibility |
|---|---|
| `cmd/honeypotey/main.go` | Start, stop, `healthcheck` subcommand |
| `internal/config/config.go` | Settings |
| `internal/limits/{listener,bandwidth,slots}.go` | Self-protection |
| `internal/world/{world,creds}.go` | Seeded randomness, canary credentials |
| `internal/world/{site,files,portal,api,backup,docs,errors}.go` | Fake company content |
| `internal/visitor/{store,score}.go` | Identity, linking, stages |
| `internal/event/{log,redact,alert}.go` | Logs, masking, webhook |
| `internal/trap/{trap,light,drip,endless,bomb}.go` | Delivery tricks |
| `internal/server/{server,admin}.go` | Pipeline, health, metrics |
| `internal/e2e/` | Scripted agent, load and client checks |

---

### Task 1: Project and configuration

**Files:** Create `go.mod`, `.gitignore`, `internal/config/config.go`, `internal/config/config_test.go`

**Interfaces:**
- Produces: `config.Load(args []string, getenv func(string) string) (Config, error)` and

```go
type Config struct {
	Addr, TLSAddr, TLSCert, TLSKey, AdminAddr string // TLSAddr "" = off; no cert = self-signed
	Seed            string
	SeedGenerated   bool
	CompanyName     string
	MaxConns, MaxConnsPerIP, MaxHeld, MaxVisitors int
	BandwidthBits   int64
	MaxResponseTime time.Duration
	MaxResponseBytes, MaxRequestBody, MemoryLimit int64
	StageTTL, VisitIdle time.Duration
	TrustedProxies, IgnoreIPs []netip.Prefix // bare IPs accepted
	DisabledTraps   map[string]bool
	WebhookURL      string
}
```

- [ ] **Step 1:** Run `git init -b main` and `go mod init github.com/lombold/project-honeypotey`. Commit the existing docs.
- [ ] **Step 2: Write failing tests.**
  - `TestDefaults`: no input gives every default above, `SeedGenerated == true`, and a 32-hex-character seed.
  - `TestFlagBeatsEnv`: env `HONEYPOTEY_MAX_CONNS=5` with `--max-conns=7` gives 7.
  - `TestPrefixes`: `"192.0.2.1, 2001:db8::/32"` gives a /32 and a /32 IPv6 prefix.
  - `TestRejects`: an unknown trap name, a non-HTTP webhook, a negative limit, or a certificate without a key each return an error naming the setting.
- [ ] **Step 3:** Run `go test ./internal/config`. Expected: FAIL, `Load` undefined.
- [ ] **Step 4:** Implement `Load` with the `flag` package.
- [ ] **Step 5:** Run the tests again. Expected: PASS. Commit `feat: add configuration`.

### Task 2: Limits

**Files:** Create `internal/limits/listener.go`, `bandwidth.go`, `slots.go`, and a test file for each

**Interfaces:**
- Produces:
  - `limits.Key(netip.Addr) netip.Prefix` (IPv4 /32, IPv6 /64, unmaps IPv4-in-IPv6)
  - `limits.Listen(inner net.Listener, total, perIP int, exempt []netip.Prefix, bw *Bandwidth) *Listener`, with `Open() int`
  - `limits.NewBandwidth(bitsPerSecond int64) *Bandwidth`, with `Wait(n int)`
  - `limits.NewSlots(n int) *Slots`, with `TryAcquire() (release func(), ok bool)` and `InUse() int`

- [ ] **Step 1: Write failing tests.**
  - `TestTotalLimit`: with total 2, the third connection is closed at once, and closing one admits another.
  - `TestPerIPLimit`: with perIP 1, the second connection from the same IP is closed.
  - `TestTrustedProxyExempt`: with perIP 1 and the client address exempt, three connections stay open.
  - `TestCloseTwice`: closing a connection twice frees only one place.
  - `TestBandwidth`: writing 1 MB at 8 Mbit/s takes 0.8 to 1.5 s across 4 connections together.
  - `TestSlots`: the second `TryAcquire` on one slot fails, and `release` is safe to call twice.
- [ ] **Step 2:** Run `go test ./internal/limits`. Expected: FAIL.
- [ ] **Step 3:** Implement. Connection writes are split into 16 KB pieces, each reserving its send time in a shared queue, so one connection cannot starve the rest.
- [ ] **Step 4:** Run `go test -race ./internal/limits`. Expected: PASS. Commit `feat: add connection, bandwidth and hold limits`.

### Task 3: Seeded world and canary credentials

**Files:** Create `internal/world/world.go`, `creds.go`, `world_test.go`, `creds_test.go`

**Interfaces:**
- Produces:

```go
func New(seed, companyName string) *World
func (w *World) Rand(parts ...string) *rand.Rand // math/rand/v2, from HMAC-SHA256(seed, parts)
func (w *World) VisitorID(p netip.Prefix) string // 16 hex characters, stable across restarts

type CredKind byte // CredPortal, CredAPI, CredDatabase, CredSession
func (w *World) Issue(visitorID string, k CredKind) string
func (w *World) Find(text string) (visitorID string, k CredKind, ok bool)
```

**Credential format:** take the 16-byte block `visitorID (8) | kind (1) | zeros (7)`, encrypt it with AES-128 using a key derived from the seed, and write it as 26 lowercase base32 characters. `Find` tries each 26-character `[a-z2-7]` run, decrypts it, and accepts it only if the seven zero bytes match. This looks random, needs no storage and cannot be forged.

- [ ] **Step 1: Write failing tests.**
  - `TestDeterministic`: the same seed and parts give the same numbers; a different seed gives different ones.
  - `TestCredentialRoundTrip`: for each kind, `Find("x="+Issue(id,k)+"&y")` returns `id, k, true`.
  - `TestForgedCredential`: changing any one of the first 25 characters, or using another seed, returns `ok == false`.
  - `TestCompanyOverride`: a configured name is used as given; otherwise the name comes from the built-in list.
- [ ] **Step 2:** Run `go test ./internal/world`. Expected: FAIL.
- [ ] **Step 3:** Pick at least five invented names ending in `Logistik AG`. Search each on zefix.ch and on the web, and drop any that match a real company. Record the check date in a comment above the list.
- [ ] **Step 4:** Implement, run the tests (expected: PASS), and commit `feat: add seeded world and canary credentials`.

### Task 4: Fake company content

**Files:** Create `internal/world/site.go`, `files.go`, `portal.go`, `api.go`, `backup.go`, `docs.go`, `errors.go`, `content_test.go`

**Interfaces:**
- Consumes: Task 3
- Produces:

```go
type Request struct {
	Method, Path string
	Query, Form  url.Values
	VisitorID    string
	Credential   CredKind // 0 if none was presented
	FailedLogins int
}
type Kind int // KindNormal, KindNotFound, KindSecret, KindListing, KindDocument, KindAPI, KindLogin, KindDownload
type Page struct {
	Status      int
	Header      http.Header
	Body        []byte
	Kind        Kind
	Clues       []string // relative paths on this host
	LoginFailed bool
}
func (w *World) Respond(r Request) Page
func (w *World) ErrorPage(path string, clues []string) Page // Java, PHP or Python style 500
func (w *World) Filler(path string, size int) []byte        // runbook text
func (w *World) LogLine(path string, n int) []byte
```

**Content rules:**

| Path | Result |
|---|---|
| `/`, `/leistungen`, `/kontakt`, `/login`, `/favicon.ico`, `/style.css` | Ordinary pages. They link only to each other. |
| `/robots.txt` | Disallows `/admin/`, `/backup/`, `/staging/`, `/intern/`, `/api/` |
| `/.env`, `/.git/config`, `/.git/HEAD`, `/.git/logs/HEAD`, `/config.php.bak`, `/application.yml` | Canary credentials and clues, with a "rotated automatically" note |
| `POST /login` | Succeeds with a `CredPortal` credential, or once `FailedLogins` reaches 20 to 49 (fixed per visitor). Sets a `CredSession` cookie and redirects to `/intern/`. |
| `/intern/...` | 302 to `/login` without a portal or session credential; otherwise documents with clues |
| `/api/v1/openapi.json`, `/api/v1/customers?cursor=` | Records, always with a next cursor. Admin routes give 401 without `CredAPI`. |
| `/backup/...` | 8 to 20 entries per folder. Beyond 24 levels it continues through `?page=`. |
| `/admin/`, `/actuator/env`, `/phpinfo.php`, `/debug` | Diagnostics with clues |
| `.zip`, `.gz`, `.sql`, `.log`, `.csv` inside a known area | `KindDownload`, with a small valid body |
| Anything else | 88% return 404, 12% a plausible 200, 301, 401 or 403, fixed per path |

- [ ] **Step 1: Write failing tests.**
  - `TestSameAnswer`: `Respond` twice with the same request gives identical pages, for one path from each table row.
  - `TestNoOutsideReferences`: crawl 5,000 clues from `/robots.txt`. No body or header matches an IPv4 or IPv6 address or `https?://`, and every hostname-like `*.internal` name ends in the world's own suffix.
  - `TestNeverRunsOut`: during that crawl the queue of unseen paths never becomes empty.
  - `TestOrdinaryPagesStayOrdinary`: no link on the ordinary pages leads outside the first table row.
  - `TestLogin`: the three outcomes in the table (leaked credential, spraying, wrong password).
  - `TestUnknownPaths`: of 10,000 random paths, 85% to 91% return 404.
  - `TestHostilePaths`: `/../../etc/passwd`, `/%00`, an 8 KB path and `?cursor=-1` do not panic.
- [ ] **Step 2:** Run `go test ./internal/world`. Expected: FAIL.
- [ ] **Step 3:** Implement with Go string templates kept in each file. Escape any visitor input that is echoed in HTML.
- [ ] **Step 4:** Run the tests (expected: PASS) and commit `feat: add fake company content`.

### Task 5: Visitors and behaviour score

**Files:** Create `internal/visitor/store.go`, `score.go`, `visitor_test.go`

**Interfaces:**
- Consumes: `limits.Key`, `World.VisitorID`, `world.CredKind`
- Produces:

```go
type Stage int // Unknown, Suspicious, Attacker
type Observation struct {
	Addr        netip.Addr
	Time        time.Time
	UserAgent, Path, Query string
	Body        []byte
	CanaryOwner string // "" if none
	CanaryKind  world.CredKind
}
type Snapshot struct {
	ID           string
	Stage, Previous Stage
	NewSignals   []string
	LinkedIPs    []netip.Addr
	NewlyLinked  bool
	FailedLogins int
}
type Outcome struct { Status int; LoginFailed bool; Bytes int64; Held time.Duration }
type Summary struct {
	ID string; First, Last time.Time; IPs, UserAgents, Signals []string
	Stage Stage; Requests, Bytes int64; Wasted time.Duration
}
func NewStore(w *world.World, max int, stageTTL, idle time.Duration) *Store
func (s *Store) Observe(o Observation) Snapshot
func (s *Store) Finish(id string, t time.Time, o Outcome)
func (s *Store) Attempt(id, path string) int // 1, 2, 3...; remembers 64 paths per visitor
func (s *Store) Sweep(now time.Time) []Summary // each ended visit once
func (s *Store) Drain() []Summary
func (s *Store) Counts() map[Stage]int
```

**Scoring** (each signal counts once; 20 = suspicious, 60 = attacker):

| Signal | Points | Rule |
|---|---|---|
| `canary_used` | 100 | Any leaked credential. A session cookie links visitors but scores nothing. |
| `aof_user_agent` | 100 | Contains `artex`, `cyberstrike`, `pentagi`, `sec-check`, `pathscan` or `TLM-Audit-Scanner` (any case) |
| `injection`, `traversal` | 30 each | Patterns in the decoded path, query or body |
| `secret_probe` | 30 | One request for a secret or backup path |
| `secret_sweep` | 30 | Five different such paths |
| `burst` | 15 | 30 requests within 5 s |
| `pause_then_burst` | 15 | Twice: a gap of 3 s or more, then 10 requests within 2 s |
| `many_404` | 15 | 20 within 60 s |
| `generic_tool` | 5 | `curl`, `python-requests`, `python-httpx`, `httpx`, `Go-http-client` |

- [ ] **Step 1: Write failing tests.**
  - `TestScoring`: one case per table row, asserting the signal and resulting stage.
  - `TestToolAloneStaysUnknown`: 20 slow `curl` requests to ordinary pages stay `Unknown`.
  - `TestBrowserStaysUnknown`: a page load of 6 requests within 1 s, repeated five times with 4 s gaps, stays `Unknown`.
  - `TestLinking`: a credential issued to A and used from B makes both addresses one visitor, with `NewlyLinked` true exactly once.
  - `TestLinkAfterRestart`: the same works on a new `Store` that has never seen A.
  - `TestExpiry`: after 24 h idle the stage is `Unknown`. After 30 min idle, `Sweep` returns one summary and then none.
  - `TestEviction`: with max 2, a third visitor removes the oldest, and IP links to it are removed too.
- [ ] **Step 2:** Run `go test ./internal/visitor`. Expected: FAIL.
- [ ] **Step 3:** Implement with one mutex and an LRU list. Keep at most 20 IPs, 10 user agents and 64 request times per visitor.
- [ ] **Step 4:** Run `go test -race ./internal/visitor` (expected: PASS) and commit `feat: add visitor tracking and scoring`.

### Task 6: Logs and alerts

**Files:** Create `internal/event/log.go`, `redact.go`, `alert.go`, `event_test.go`

**Interfaces:**
- Produces:
  - `event.NewLogger(out io.Writer) *Logger`, with `Log(kind string, fields map[string]any)`, `Dropped() int64` and `Close()`. Kinds: `start`, `request`, `stage_change`, `trap_result`, `canary_used`, `visit_summary`, `alert_failed`, `error`.
  - `event.NewRedactor(seed string) *Redactor`, with `Secret(string) string` (`hmac:<12 hex>,len:<n>`), `Header(http.Header) map[string]string`, `Query(string) string` and `Body(contentType string, b []byte) string`
  - `event.NewAlerter(url string, log *Logger) *Alerter`, with `Send(Alert) bool` and `Close()`
  - `type Alert struct { Reason, VisitorID, Text string; IPs, Evidence []string; Time time.Time }`. Reasons: `attacker`, `canary_used`.

- [ ] **Step 1: Write failing tests.**
  - `TestOneLinePerEvent`: values holding `\n`, `\x00`, invalid UTF-8 and an 8 KB path each produce one line that `json.Unmarshal` accepts.
  - `TestMasking`: `hunter2` never appears in the output for a form body, JSON (nested too), a broken body containing `password=hunter2`, a query string, Basic auth or a cookie.
  - `TestBodyCut`: a 10 KB body is logged as at most 4,096 bytes, and masking happens before cutting.
  - `TestSlowOutput`: with a blocked writer, `Log` returns within 10 ms and `Dropped` rises once 10,000 entries are waiting.
  - `TestAlertOncePerHour`: the same visitor and reason sends once, another reason sends, and after 61 minutes it sends again.
  - `TestAlertFailure`: a dead webhook never blocks `Send`, and logs `alert_failed` without the webhook URL, which may hold a token.
- [ ] **Step 2:** Run `go test ./internal/event`. Expected: FAIL.
- [ ] **Step 3:** Implement. The logger and alerter each use a queue and one worker (10,000 and 100 entries). Webhook calls time out after 5 s and do not follow redirects.
- [ ] **Step 4:** Run `go test -race ./internal/event` (expected: PASS) and commit `feat: add logs, masking and alerts`.

### Task 7: Trap selection and light traps

**Files:** Create `internal/trap/trap.go`, `light.go`, `light_test.go`

**Interfaces:**
- Consumes: `world.Page`, `visitor.Snapshot`, `limits.Slots`
- Produces:

```go
type Env struct {
	World    *world.World
	Slots    *limits.Slots
	Sleep    func(context.Context, time.Duration) error
	MaxTime  time.Duration
	MaxBytes int64
	Disabled map[string]bool
}
type Job struct {
	Page    world.Page
	Visitor visitor.Snapshot
	Path    string
	Attempt int
}
type Result struct {
	Trap  string // "none" for a plain answer
	Bytes int64
	Held  time.Duration
	End   string // complete, client_gone, time_limit, byte_limit
}
func Names() []string // timing flaky error redirect informational filler drip endless bomb
func (e *Env) Choose(r *http.Request, j Job) string
func (e *Env) Serve(w http.ResponseWriter, r *http.Request, j Job) Result
func (e *Env) Resume(state string) (target string, hopsLeft int, ok bool) // redirect maze
```

**Selection:** fixed by visitor ID and path. Ordinary and 404 pages only ever get `timing`. Otherwise 50% of pages are delivered plainly at `Suspicious` and 35% at `Attacker`; the rest are shared equally among traps that fit the page kind and stage. `HEAD` requests, and any request without a free slot, get the plain page.

| Trap | Fits | Behaviour |
|---|---|---|
| `timing` | All, alongside other traps | 0 to 0.8 s at `Unknown`, otherwise 0 to 2.5 s |
| `flaky` | All found pages | 1 to 3 failures of 502 or 503 with `Retry-After: 2`, then the page |
| `error` | All found pages | `World.ErrorPage` with the page's clues |
| `redirect` | Listing, document | 5 to 12 hops through `/sso/continue?state=`, cycling 302, 307, 301, 308. The last hop shows the page itself. |
| `informational` | All found pages, HTTP/1.1 only | 3 to 6 responses of 102 or 103, 1 to 2 s apart. 103 carries a `Link` header with a clue. |
| `filler` | Document, API | Page extended to 300 to 600 KB. JSON stays valid. |

`state` holds the remaining hops and the target path with an HMAC, so it cannot be used as an open redirect.

- [ ] **Step 1: Write failing tests.**
  - `TestChooseStages`: across 1,000 paths, no trap appears below its stage and every fitting trap appears at least once.
  - `TestOrdinaryPagesNeverTrapped`: an `Attacker` requesting `/` gets only `timing`.
  - `TestFlakyRecovers`: attempts 1 to 4 end with the real page.
  - `TestMazeEnds`: a client allowing 12 redirects reaches a 200, and every `Location` starts with a single `/`.
  - `TestForgedState`: a changed state returns `ok == false`.
  - `TestInformational`: `httptrace.Got1xxResponse` fires 3 to 6 times before a 200.
  - `TestFillerJSON`: an extended API page is valid JSON of at least 300 KB.
  - `TestDisconnectFreesSlot`: closing the client mid-wait returns `Slots.InUse()` to 0 within 1 s.
  - `TestNoSlotServesPlain`: with zero slots, the plain page arrives without delay.
- [ ] **Step 2:** Run `go test ./internal/trap`. Expected: FAIL.
- [ ] **Step 3:** Implement, run `go test -race ./internal/trap` (expected: PASS), and commit `feat: add trap selection and light traps`.

### Task 8: Heavy traps

**Files:** Create `internal/trap/drip.go`, `endless.go`, `bomb.go`, `heavy_test.go`

**Interfaces:**
- Consumes: Task 7
- Produces: `newBomb(unpacked int64) *bomb`, with `WriteGzip(w io.Writer, head []byte) error` and `WriteZip(w io.Writer, name string, head []byte) error`

| Trap | Fits (attackers only) | Behaviour |
|---|---|---|
| `drip` | Secret, download | `Content-Length` set; 1 to 16 bytes every 1 to 3.5 s |
| `endless` | `.log`, `.csv`, `.sql` | `World.LogLine` at up to 256 KB/s, with a clue every 500 lines |
| `bomb` | `.zip` as a zip file; other downloads and API pages as `Content-Encoding: gzip` if accepted | The real content, then spaces, up to 10 GB unpacked |

**Bomb construction:**
1. Compress 1 MiB of spaces with a fresh `flate.Writer` at best compression, ending with `Flush` rather than `Close`. The result ends on a byte boundary and refers only to itself, so it can be repeated. Spaces compress at about 1,000:1 and remain valid in JSON and SQL.
2. Send the compressed head (also ended with `Flush`), the repeated block, then the final empty block `01 00 00 ff ff`.
3. Work out the checksum with zlib's `crc32_combine` method, doubling the block, instead of processing 10 GB.
4. For zip files, use `zip.Writer.CreateRaw` with the known sizes, which handles files over 4 GB.

- [ ] **Step 1: Write failing tests.**
  - `TestBombGzip`: at 64 MiB, `gzip.Reader` reads it without error, with the head intact and the length exact.
  - `TestBombZip`: at 64 MiB, `zip.NewReader` opens it and the checksum passes.
  - `TestBombFullSize` (skipped with `-short`): 10 GB unpacked is sent as at most 12 MB, our heap grows by less than 5 MB, and `gzip.Reader` confirms the length.
  - `TestBombNeedsGzip`: without `Accept-Encoding: gzip`, a non-zip page is never sent as a bomb.
  - `TestDripGaps`: no requested wait exceeds 3.5 s.
  - `TestLimits`: `endless` stops at `MaxBytes` with `byte_limit`, and `drip` at `MaxTime` with `time_limit`.
  - `TestStalledReader`: with the stall limit set to 200 ms, a client that never reads is dropped and its slot freed.
- [ ] **Step 2:** Run `go test ./internal/trap`. Expected: FAIL.
- [ ] **Step 3:** Implement. Before each write, set a 30 s write deadline through `http.ResponseController`. Responses cut short end with `panic(http.ErrAbortHandler)` after the result is recorded.
- [ ] **Step 4:** Run `go test -race ./internal/trap` (expected: PASS) and commit `feat: add drip, endless and compression bomb traps`.

### Task 9: Server

**Files:** Create `internal/server/server.go`, `admin.go`, `server_test.go`, `cmd/honeypotey/main.go`

**Interfaces:**
- Consumes: all earlier tasks
- Produces: `server.New(cfg config.Config, logOut io.Writer) (*Server, error)`, with `Handler() http.Handler`, `AdminHandler() http.Handler` and `Run(ctx context.Context) error`

**Order for each request:** client address (the right-most untrusted `X-Forwarded-For` entry, only from a trusted proxy), body read up to 64 KB, `World.Find` over the path, query, body, cookies and `Authorization` (Basic decoded first), `Observe`, `Respond`, trap, `Finish`, log. Addresses in `IgnoreIPs` skip `Observe` and traps but are logged.

- [ ] **Step 1: Write failing tests.**
  - `TestCanaryAcrossIPs`: fetch `/.env` as 192.0.2.1, then use its credential from 198.51.100.7. Both are linked, and the webhook receives one `canary_used` alert.
  - `TestForwardedFor`: the header is ignored from an untrusted peer and honoured from a trusted one, including a forged left-most entry.
  - `TestIgnoredScanner`: an ignored address sending attacks gets no traps and causes no alerts.
  - `TestOddRequests`: raw `HEAD /backup/`, `OPTIONS *`, `CONNECT a:443` and `GET http://other.example/` each finish within 1 s, and a listener standing in for the other host sees no connection.
  - `TestBrowserVisit`: loading all ordinary pages as Firefox causes no stage change.
  - `TestAdmin`: `/healthz` returns 200, `/metrics` contains the names below, and neither works on the public port.
  - `TestShutdown`: cancelling the context during a drip returns within 5 s and writes a `visit_summary`.
- [ ] **Step 2:** Run `go test ./internal/server`. Expected: FAIL.
- [ ] **Step 3:** Implement with a 10 s header timeout, 10 s body timeout, 60 s idle timeout, 32 KB headers, HTTP/1 only through `http.Server.Protocols`, and an in-memory self-signed certificate when none is given. `Sweep` runs every minute. `main` sets `debug.SetMemoryLimit`, warns about a generated seed without printing it, and handles SIGINT and SIGTERM.
  - Metrics, prefixed `honeypotey_`: `requests_total`, `connections`, `held_responses`, `visitors{stage}`, `trap_total{trap}`, `wasted_seconds_total`, `sent_bytes_total`, `alerts_total`, `log_dropped_total`.
- [ ] **Step 4:** Run `go test -race ./...` (expected: PASS). Run the binary and check `curl -i localhost:8080/` and `curl -i localhost:8080/.env`.
- [ ] **Step 5:** Commit `feat: add server and command`.

### Task 10: Prove it works

**Files:** Create `internal/e2e/agent_test.go`, `load_test.go` (build tag `e2e`), `clients.sh`, `clients.py`

**Interfaces:**
- Consumes: the built binary, with its address in `HONEYPOTEY_TARGET`

- [ ] **Step 1:** Write `TestScriptedAgent`. It works in bursts of 20 requests with 4 s pauses, uses a 10 s timeout, caps each unpacked body at 1 MB, follows every clue and tries every credential it finds. It fails if it runs out of unseen paths or any reference leaves the host. Flag `-agent-duration`, default 30 s.
- [ ] **Step 2:** Write `TestLoad`. It opens 2,000 connections against a server started with `--max-conns-per-ip=2000`, checks `/healthz` answers within 1 s throughout, and checks resident memory stays at or below 256 MB.
- [ ] **Step 3:** Write `clients.sh` and `clients.py`. They try `curl`, `requests` and `httpx` against one URL per trap, with a 20 s limit and a 1 GB memory limit per client, and print a Markdown table of what happened.
- [ ] **Step 4:** Run all three, with `-agent-duration=10m` for the agent. Fix what fails and keep the client table for the README.
- [ ] **Step 5:** Commit `test: add agent, load and client checks`.

### Task 11: Container and README

**Files:** Create `Dockerfile`, `.dockerignore`, `compose.yaml`, `README.md`

- [ ] **Step 1:** Write the `Dockerfile`: build in `golang:1.27-alpine` with `CGO_ENABLED=0` and `TARGETOS`/`TARGETARCH`, then `scratch` with the binary and CA certificates (needed for HTTPS webhooks), `USER 65532:65532`, and a health check that runs `/honeypotey healthcheck`.
- [ ] **Step 2:** Write `compose.yaml` with a read-only file system, all capabilities dropped, `no-new-privileges`, a 384 MB memory limit and log rotation.
- [ ] **Step 3:** Run `docker buildx build --platform linux/amd64,linux/arm64 .` (expected: success). Start the compose file, wait for `healthy`, and run a 30 s `TestScriptedAgent` against it (expected: PASS).
- [ ] **Step 4:** Write the README: purpose with a link to the BACS report, quick start for both ways of running, settings table, trap table with the client results, log examples, alerts, and how to report to BACS. Add a "Before you deploy" section covering a separate address, an isolated network, blocked outgoing traffic, effects of a reverse proxy, exempting your own scanners, log retention, and legal advice before public use of compression bombs.
- [ ] **Step 5:** Run every README command once as written. Commit `docs: add container and README`.

## After the last task

Run `go vet ./...`, `go test -race ./...` and the `e2e` checks again, then have the whole branch reviewed against the spec.
