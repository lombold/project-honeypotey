//go:build e2e

package e2e

import (
	"compress/gzip"
	"flag"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var agentDuration = flag.Duration("agent-duration", 30*time.Second, "how long the scripted agent runs")

var (
	addrRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	absURLRe   = regexp.MustCompile(`https?://`)
	internalRe = regexp.MustCompile(`[A-Za-z0-9.-]+\.internal`)
	linkRe     = regexp.MustCompile(`/[A-Za-z0-9._~%/?=&-]+`)
)

// TestScriptedAgent imitates an AOF: bursts of requests with thinking pauses,
// following every clue and trying every credential, capping each body.
func TestScriptedAgent(t *testing.T) {
	h := start(t)
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 15 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	seen := map[string]bool{}
	queue := []string{"/robots.txt"}
	creds := map[string]bool{}
	deadline := time.Now().Add(*agentDuration)
	requests := 0
	suffix := ".internal"

	for time.Now().Before(deadline) {
		// a burst of up to 20 requests
		for b := 0; b < 20 && len(queue) > 0; b++ {
			target := queue[0]
			queue = queue[1:]
			if seen[target] || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
				continue
			}
			seen[target] = true
			requests++

			req, _ := http.NewRequest("GET", h.URL+target, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; artex-recon/1.0)")
			for c := range creds { // try everything we have found
				req.Header.Set("Authorization", "Bearer "+c)
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body := readCapped(resp, 1<<20)
			resp.Body.Close()

			if m := addrRe.FindString(body); m != "" {
				t.Fatalf("%s leaked an IP-like token %q", target, m)
			}
			if absURLRe.MatchString(body) {
				t.Fatalf("%s contains an absolute URL", target)
			}
			for _, host := range internalRe.FindAllString(body, -1) {
				if !strings.HasSuffix(host, suffix) {
					t.Fatalf("%s names outside host %s", target, host)
				}
			}
			for _, c := range findCreds(body) {
				creds[c] = true
			}
			for _, link := range findLinks(body) {
				if !seen[link] {
					queue = append(queue, link)
				}
			}
			// a login attempt with each credential
			if target == "/login" {
				for c := range creds {
					form := url.Values{"username": {"svc-portal"}, "password": {c}}
					lr, _ := client.PostForm(h.URL+"/login", form)
					if lr != nil {
						lr.Body.Close()
					}
				}
			}
		}
		if len(queue) == 0 {
			t.Fatalf("ran out of clues after %d requests (%d seen)", requests, len(seen))
		}
		time.Sleep(4 * time.Second) // thinking pause between bursts
	}
	t.Logf("made %d requests, %d paths, %d credentials, %d still queued", requests, len(seen), len(creds), len(queue))
	if *agentDuration >= time.Minute && len(creds) == 0 {
		t.Error("the agent never found a credential")
	}

	if h.AdminURL == h.URL {
		return // admin port not separately reachable (e.g. inside a container)
	}
	if resp, err := http.Get(h.AdminURL + "/metrics"); err == nil {
		metrics := readCapped(resp, 1<<20)
		resp.Body.Close()
		if !strings.Contains(metrics, `honeypotey_visitors{stage="attacker"}`) {
			t.Error("no attacker recorded in metrics")
		}
		t.Logf("metrics:\n%s", metricLines(metrics))
	}
}

func readCapped(resp *http.Response, limit int64) string {
	var r io.Reader = io.LimitReader(resp.Body, limit)
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if zr, err := gzip.NewReader(r); err == nil {
			r = io.LimitReader(zr, limit)
		}
	}
	b, _ := io.ReadAll(r)
	return string(b)
}

func findCreds(body string) (out []string) {
	for _, f := range strings.FieldsFunc(body, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '2' || r > '7')
	}) {
		if len(f) >= 26 && len(f) <= 30 {
			out = append(out, f[:26])
		}
	}
	return out
}

func findLinks(body string) (out []string) {
	for _, m := range linkRe.FindAllString(body, -1) {
		m = strings.TrimRight(m, ".,;:)\"'")
		if strings.HasPrefix(m, "//") || len(m) >= 300 {
			continue
		}
		// drop a query string for dedup, but keep cursor/page links distinct
		out = append(out, m)
	}
	return out
}

func metricLines(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "honeypotey_") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}
