package visitor

import (
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Stage says how sure we are that a visitor is attacking.
type Stage int

const (
	Unknown Stage = iota
	Suspicious
	Attacker
)

func (s Stage) String() string { return [...]string{"unknown", "suspicious", "attacker"}[s] }

const (
	suspiciousAt = 20
	attackerAt   = 60
)

// points per signal. Each counts once per visitor.
var points = map[string]int{
	"canary_used":      100,
	"aof_user_agent":   100,
	"injection":        30,
	"traversal":        30,
	"secret_probe":     30,
	"secret_sweep":     30,
	"burst":            15,
	"pause_then_burst": 15,
	"many_404":         15,
	"generic_tool":     5,
}

func stageFor(score int) Stage {
	switch {
	case score >= attackerAt:
		return Attacker
	case score >= suspiciousAt:
		return Suspicious
	}
	return Unknown
}

var (
	// User agents named in the BACS report of 16 December 2026, page 8.
	aofAgent    = regexp.MustCompile(`(?i)artex|cyberstrike|pentagi|sec-check|pathscan|tlm-audit-scanner`)
	genericTool = regexp.MustCompile(`(?i)^(curl/|python-requests/|python-httpx/|httpx|go-http-client/)`)

	anywhere = regexp.MustCompile(`(?i)\$\{jndi:|<script|\{\{.{0,80}\}\}`)
	inInput  = regexp.MustCompile(`(?i)union\s+(all\s+)?select|['"]\s*(or|and)\s+['"\d]|\bor\s+1\s*=\s*1|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|<\?php|<!entity|[;|&]\s*(cat|id|ls|whoami|uname|wget|curl|nc|bash|sh|ping)\b(\s|$)|\$\((cat|id|ls|whoami|curl|wget)`)
	upwards  = regexp.MustCompile(`(?i)\.\.[/\\]|/etc/(passwd|shadow|hosts)|win\.ini`)

	secretPath = regexp.MustCompile(`(?i)/\.(env|git|svn|aws|ssh|docker|npmrc|htpasswd|ds_store)|\.(bak|old|swp|sql|zip|gz|tgz|tar|key|pem|kdbx)$|^/backup|/wp-config|/id_(rsa|ed25519)|/actuator|/phpinfo|/server-status|/credentials|/application\.(yml|yaml|properties)|/config\.(php|json|yml|yaml)`)
)

func decode(s string) string {
	for range 2 { // attackers often encode twice
		d, err := url.QueryUnescape(s)
		if err != nil {
			break
		}
		s = d
	}
	return s
}

// contentSignals looks at one request on its own.
func contentSignals(o Observation) (found []string) {
	input := strings.Join([]string{decode(o.Path), decode(o.Query), decode(string(o.Body))}, "\n")
	if o.CanaryOwner != "" && !o.sessionOnly() {
		found = append(found, "canary_used")
	}
	if aofAgent.MatchString(o.UserAgent) {
		found = append(found, "aof_user_agent")
	} else if genericTool.MatchString(o.UserAgent) {
		found = append(found, "generic_tool")
	}
	if inInput.MatchString(input) || anywhere.MatchString(input) || anywhere.MatchString(o.UserAgent) {
		found = append(found, "injection")
	}
	if upwards.MatchString(input) {
		found = append(found, "traversal")
	}
	if secretPath.MatchString(o.Path) {
		found = append(found, "secret_probe")
	}
	return found
}

// rhythm watches the timing of requests.
type rhythm struct {
	recent     [30]int64 // request times, a ring
	next       int
	last       int64
	burstStart int64
	inBurst    int // requests since the last pause, 0 before the first pause
	bursts     int
}

func (r *rhythm) add(t time.Time) (found []string) {
	now := t.UnixMilli()
	r.recent[r.next] = now
	r.next = (r.next + 1) % len(r.recent)
	if first := r.recent[r.next]; first != 0 && now-first <= 5000 {
		found = append(found, "burst")
	}

	switch {
	case r.last != 0 && now-r.last >= 3000:
		r.burstStart, r.inBurst = now, 1
	case r.inBurst > 0:
		r.inBurst++
		if r.inBurst == 10 && now-r.burstStart <= 2000 {
			r.bursts++
		}
	}
	r.last = now
	if r.bursts >= 2 {
		found = append(found, "pause_then_burst")
	}
	return found
}

// misses counts 404 answers: 20 within 60 seconds is a signal.
type misses struct {
	recent [20]int64
	next   int
}

func (m *misses) add(t time.Time) bool {
	m.recent[m.next] = t.UnixMilli()
	m.next = (m.next + 1) % len(m.recent)
	first := m.recent[m.next]
	return first != 0 && t.UnixMilli()-first <= 60_000
}
