package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"net/netip"

	"github.com/lombold/project-honeypotey/internal/config"
	"github.com/lombold/project-honeypotey/internal/world"
)

type logSink struct {
	mu    sync.Mutex
	lines []map[string]any
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, line := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			s.lines = append(s.lines, m)
		}
	}
	return len(p), nil
}

func (s *logSink) events(kind string) (out []map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.lines {
		if m["event"] == kind {
			out = append(out, m)
		}
	}
	return out
}

type webhook struct {
	mu     sync.Mutex
	alerts []map[string]any
}

func (h *webhook) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.alerts)
}

func (h *webhook) RoundTrip(r *http.Request) (*http.Response, error) {
	var m map[string]any
	json.NewDecoder(r.Body).Decode(&m)
	h.mu.Lock()
	h.alerts = append(h.alerts, m)
	h.mu.Unlock()
	return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
}

func newServer(t *testing.T, change func(*config.Config)) (*Server, *logSink) {
	t.Helper()
	cfg, err := config.Load(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Seed, cfg.SeedGenerated = "server-test-seed", false
	cfg.BandwidthBits = 10_000_000_000
	if change != nil {
		change(&cfg)
	}
	sink := &logSink{}
	s, err := New(cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, sink
}

func TestBrowserVisitStaysQuiet(t *testing.T) {
	s, sink := newServer(t, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := srv.Client()
	for _, path := range []string{"/", "/leistungen", "/kontakt", "/login", "/style.css", "/favicon.ico"} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/145.0")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s returned %d", path, resp.StatusCode)
		}
	}
	if changes := sink.events("stage_change"); len(changes) != 0 {
		t.Errorf("an ordinary visit changed stage: %v", changes)
	}
}

func TestCanaryAcrossIPs(t *testing.T) {
	hook := &webhook{}
	s, sink := newServer(t, func(c *config.Config) {
		c.WebhookURL = "https://hooks.example/x"
		c.TrustedProxies = parsePrefixes(t, "127.0.0.1")
		for _, n := range []string{"flaky", "error", "redirect", "informational", "filler", "drip", "endless", "bomb"} {
			c.DisabledTraps[n] = true
		}
	})
	s.setAlertTransport(hook)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	// fetch the secret as one IP
	req, _ := http.NewRequest("GET", srv.URL+"/.env", nil)
	req.Header.Set("X-Forwarded-For", "192.0.2.10")
	resp, _ := srv.Client().Do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cred := findCredential(t, s.world, string(body))

	// use it from another IP
	req, _ = http.NewRequest("GET", srv.URL+"/api/v1/customers", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	req.Header.Set("Authorization", "Bearer "+cred)
	resp, _ = srv.Client().Do(req)
	resp.Body.Close()

	s.Flush()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hook.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	hook.mu.Lock()
	defer hook.mu.Unlock()
	canaryAlerts := 0
	for _, a := range hook.alerts {
		if a["reason"] == "canary_used" {
			canaryAlerts++
			ips, _ := a["ips"].([]any)
			if len(ips) != 2 {
				t.Errorf("alert names %v, want two IPs", ips)
			}
		}
	}
	if canaryAlerts != 1 {
		t.Errorf("%d canary alerts, want 1", canaryAlerts)
	}
	if len(sink.events("canary_used")) == 0 {
		t.Error("canary use was not logged")
	}
}

func TestForwardedForTrust(t *testing.T) {
	s, _ := newServer(t, func(c *config.Config) { c.TrustedProxies = parsePrefixes(t, "127.0.0.1") })
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	// a forged left-most entry behind one trusted hop: the right-most wins
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 192.0.2.50")
	resp, _ := srv.Client().Do(req)
	resp.Body.Close()
	if got := s.lastClientIP(); got != "192.0.2.50" {
		t.Errorf("client IP %q, want 192.0.2.50 (right-most)", got)
	}

	s2, _ := newServer(t, nil) // no trusted proxies
	srv2 := httptest.NewServer(s2.Handler())
	defer srv2.Close()
	req, _ = http.NewRequest("GET", srv2.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, _ = srv2.Client().Do(req)
	resp.Body.Close()
	if got := s2.lastClientIP(); got == "203.0.113.9" {
		t.Error("an untrusted X-Forwarded-For was believed")
	}
}

func TestIgnoredScanner(t *testing.T) {
	hook := &webhook{}
	s, sink := newServer(t, func(c *config.Config) {
		c.WebhookURL = "https://hooks.example/x"
		c.TrustedProxies = parsePrefixes(t, "127.0.0.1")
		c.IgnoreIPs = parsePrefixes(t, "192.0.2.0/24")
	})
	s.setAlertTransport(hook)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	for _, path := range []string{"/.env", "/.git/config", "/backup/", "/wp-config.php", "/id_rsa", "/admin/"} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-Forwarded-For", "192.0.2.77")
		req.Header.Set("User-Agent", "ARTexBot/1.0")
		resp, _ := srv.Client().Do(req)
		resp.Body.Close()
	}
	s.Flush()
	time.Sleep(100 * time.Millisecond)
	if len(hook.alerts) != 0 {
		t.Errorf("an ignored scanner raised alerts: %v", hook.alerts)
	}
	if len(sink.events("request")) == 0 {
		t.Error("ignored requests were not logged")
	}
}

func TestOddRequests(t *testing.T) {
	s, _ := newServer(t, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	raw := func(req string) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, req)
		io.Copy(io.Discard, c)
	}
	for _, req := range []string{
		"HEAD /backup/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		"GET http://other.example/ HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n",
	} {
		done := make(chan struct{})
		go func() { raw(req); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("request hung: %q", req)
		}
	}
}

func TestAdminSeparate(t *testing.T) {
	s, _ := newServer(t, nil)
	pub := httptest.NewServer(s.Handler())
	defer pub.Close()
	adm := httptest.NewServer(s.AdminHandler())
	defer adm.Close()

	if resp, _ := http.Get(adm.URL + "/healthz"); resp.StatusCode != 200 {
		t.Errorf("/healthz on admin returned %d", resp.StatusCode)
	}
	mresp, _ := http.Get(adm.URL + "/metrics")
	body, _ := io.ReadAll(mresp.Body)
	for _, name := range []string{"honeypotey_requests_total", "honeypotey_visitors", "honeypotey_trap_total", "honeypotey_wasted_seconds_total", "honeypotey_sent_bytes_total", "honeypotey_log_dropped_total"} {
		if !strings.Contains(string(body), name) {
			t.Errorf("/metrics is missing %s", name)
		}
	}
	for _, path := range []string{"/healthz", "/metrics"} {
		resp, _ := http.Get(pub.URL + path)
		pb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(pb), "honeypotey_") || strings.Contains(string(pb), "ok\n") && len(pb) < 8 {
			t.Errorf("public %s exposes the admin endpoint: %q", path, pb)
		}
	}
}

func TestShutdownWritesSummary(t *testing.T) {
	s, sink := newServer(t, func(c *config.Config) { c.VisitIdle = time.Hour })
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/.env", nil)
	req.Header.Set("X-Forwarded-For", "192.0.2.30")
	req.Header.Set("User-Agent", "curl/8.5.0")
	resp, _ := srv.Client().Do(req)
	resp.Body.Close()
	s.Close() // Close drains visits and flushes the log
	if len(sink.events("visit_summary")) == 0 {
		t.Error("shutdown wrote no visit summary")
	}
}

func TestBodyIsCapped(t *testing.T) {
	s, _ := newServer(t, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	// a huge body must not be read into memory in full
	big := io.LimitReader(zeroReader{}, 50<<20)
	req, _ := http.NewRequest("POST", srv.URL+"/login", big)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	done := make(chan struct{})
	go func() {
		resp, err := srv.Client().Do(req)
		if err == nil {
			resp.Body.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a 50 MB body was not cut off")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestReadRawResponse(t *testing.T) {
	s, _ := newServer(t, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// helpers implemented via small exported test seams on Server
func findCredential(t *testing.T, w *world.World, text string) string {
	t.Helper()
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '2' || r > '7') }) {
		if _, _, ok := w.Find(f); ok {
			return f
		}
	}
	t.Fatalf("no credential in %q", text)
	return ""
}

func parsePrefixes(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	cfg, err := config.Load([]string{"--trusted-proxies=" + s}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return cfg.TrustedProxies
}

var _ = context.Background

func TestRedirectMazeRoutes(t *testing.T) {
	s, _ := newServer(t, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// A mid-maze hop must redirect again, to a relative /sso/continue on this host.
	mid := s.MazeHop("/backup/", 3)
	resp, err := noFollow.Get(srv.URL + mid)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || !strings.HasPrefix(loc, "/sso/continue?") {
		t.Fatalf("mid hop: status %d, Location %q", resp.StatusCode, loc)
	}

	// The final hop must serve the real target page, not a 404.
	last := s.MazeHop("/backup/", 1)
	resp, err = noFollow.Get(srv.URL + last)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Index of /backup/") {
		t.Fatalf("final hop: status %d, body %.80q", resp.StatusCode, body)
	}

	// A forged state must 404, never serve a target or crash.
	resp, err = noFollow.Get(srv.URL + "/sso/continue?state=forged.AAAA")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("forged state: status %d, want 404", resp.StatusCode)
	}
}

func TestIgnoredIPNotTrapped(t *testing.T) {
	s, _ := newServer(t, func(c *config.Config) {
		c.TrustedProxies = parsePrefixes(t, "127.0.0.1")
		c.IgnoreIPs = parsePrefixes(t, "192.0.2.0/24")
	})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	for _, path := range []string{"/backup/", "/api/v1/customers", "/intern/dokumente/BETR-1234"} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-Forwarded-For", "192.0.2.50")
		req.Header.Set("User-Agent", "ARTexBot/1.0")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// No slot should ever be held for an ignored visitor.
	if n := s.env.Slots.InUse(); n != 0 {
		t.Errorf("%d slots held after ignored requests", n)
	}
	adm := httptest.NewServer(s.AdminHandler())
	defer adm.Close()
	resp, _ := http.Get(adm.URL + "/metrics")
	m := readBodyString(resp)
	if strings.Contains(m, `honeypotey_trap_total{trap="timing"}`) {
		t.Errorf("ignored IP was given the timing trap:\n%s", m)
	}
}

func TestAdminHasAllMetrics(t *testing.T) {
	s, _ := newServer(t, nil)
	adm := httptest.NewServer(s.AdminHandler())
	defer adm.Close()
	resp, _ := http.Get(adm.URL + "/metrics")
	body := readBodyString(resp)
	for _, name := range []string{"honeypotey_connections", "honeypotey_held_responses", "honeypotey_alerts_total"} {
		if !strings.Contains(body, name) {
			t.Errorf("/metrics is missing %s", name)
		}
	}
}

func readBodyString(resp *http.Response) string {
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}
