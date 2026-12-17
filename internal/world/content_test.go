package world

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"image/png"
	"io"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var ordinary = []string{"/", "/leistungen", "/kontakt", "/login", "/favicon.ico", "/style.css"}

const everything = CredSet(1<<CredPortal | 1<<CredAPI | 1<<CredSession)

func get(w *World, target string, creds CredSet) Page {
	p, q, _ := strings.Cut(target, "?")
	query, _ := url.ParseQuery(q)
	return w.Respond(Request{Method: "GET", Path: p, Query: query, VisitorID: testVisitor, Credentials: creds})
}

// readable unpacks downloads so that their contents can be checked too.
func readable(t *testing.T, target string, body []byte) string {
	t.Helper()
	p, _, _ := strings.Cut(target, "?")
	switch {
	case strings.HasSuffix(p, ".gz"):
		z, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("%s is not valid gzip: %v", target, err)
		}
		b, err := io.ReadAll(z)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		return string(b)
	case strings.HasSuffix(p, ".zip"):
		z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("%s is not a valid zip: %v", target, err)
		}
		var all strings.Builder
		for _, f := range z.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(&all, rc)
		}
		return all.String()
	}
	return string(body)
}

func crawl(t *testing.T, w *World, n int, visit func(target string, p Page)) {
	t.Helper()
	queue, seen := []string{"/robots.txt", "/.env", "/.git/logs/HEAD"}, map[string]bool{}
	for range n {
		for len(queue) > 0 && seen[queue[0]] {
			queue = queue[1:]
		}
		if len(queue) == 0 {
			t.Fatalf("ran out of clues after %d pages", len(seen))
		}
		target := queue[0]
		queue, seen[target] = queue[1:], true
		p := get(w, target, everything)
		queue = append(queue, p.Clues...)
		visit(target, p)
	}
}

func TestSameAnswer(t *testing.T) {
	w := New(testSeed, "")
	file := w.backupFile(w.Rand("test"))
	for _, target := range append(slices.Clone(ordinary), "/robots.txt", "/.env", "/.git/config", "/.git/HEAD",
		"/.git/logs/HEAD", "/config.php.bak", "/application.yml", "/intern/", "/intern/dokumente/BETR-1234",
		"/api/v1/openapi.json", "/api/v1/customers", "/api/v1/admin/exports", "/backup/", "/admin/", "/actuator/env",
		"/phpinfo.php", "/debug", "/staging/", file) {
		a, b := get(w, target, everything), get(New(testSeed, ""), target, everything)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s gave two different answers", target)
		}
		if a.Status != 200 || len(a.Body) == 0 {
			t.Errorf("%s: status %d with %d bytes, want 200 with a body", target, a.Status, len(a.Body))
		}
	}
}

func TestNeverRunsOutAndNoOutsideReferences(t *testing.T) {
	w := New(testSeed, "")
	address := regexp.MustCompile(`[0-9a-fA-F:.]{2,}`)
	internal := regexp.MustCompile(`[A-Za-z0-9.-]+\.internal`)
	crawl(t, w, 5000, func(target string, p Page) {
		if p.Status >= 400 {
			t.Errorf("clue %s leads to status %d", target, p.Status)
		}
		text := fmt.Sprint(p.Header) + readable(t, target, p.Body)
		if strings.Contains(strings.ToLower(text), "http://") || strings.Contains(strings.ToLower(text), "https://") {
			t.Errorf("%s contains an absolute URL", target)
		}
		for _, m := range address.FindAllString(text, -1) {
			if a, err := netip.ParseAddr(strings.Trim(m, ".")); err == nil {
				t.Errorf("%s contains the address %s", target, a)
			}
		}
		for _, h := range internal.FindAllString(text, -1) {
			if h != w.domain && !strings.HasSuffix(h, "."+w.domain) {
				t.Errorf("%s names outside host %s", target, h)
			}
		}
		for _, c := range p.Clues {
			if !strings.HasPrefix(c, "/") || strings.HasPrefix(c, "//") {
				t.Errorf("%s has clue %q, want a path on this host", target, c)
			}
			if !strings.Contains(text, c) {
				t.Errorf("%s does not show its clue %q", target, c)
			}
		}
	})
}

func TestNoOutsideReferencesInGeneratedText(t *testing.T) {
	w := New(testSeed, "")
	address := regexp.MustCompile(`[0-9a-fA-F:.]{2,}`)
	var all bytes.Buffer
	for i := range 60 {
		all.Write(w.ErrorPage(fmt.Sprintf("/p%d", i), []string{"/backup/"}).Body)
		all.Write(w.Filler(fmt.Sprintf("/p%d", i), 20_000))
	}
	for _, ext := range []string{".log", ".csv", ".sql"} {
		for n := range 2000 {
			all.Write(w.LogLine("/backup/x"+ext, n))
		}
	}
	if strings.Contains(all.String(), "://") {
		t.Error("generated text contains a URL")
	}
	for _, m := range address.FindAllString(all.String(), -1) {
		if a, err := netip.ParseAddr(strings.Trim(m, ".")); err == nil {
			t.Fatalf("generated text contains the address %s", a)
		}
	}
}

func TestOrdinaryPagesStayOrdinary(t *testing.T) {
	w := New(testSeed, "")
	link := regexp.MustCompile(`(?:href|src|action)="([^"]*)"`)
	for _, target := range ordinary {
		p := get(w, target, 0)
		if p.Kind != KindNormal && p.Kind != KindLogin {
			t.Errorf("%s has kind %v", target, p.Kind)
		}
		for _, m := range link.FindAllStringSubmatch(string(p.Body), -1) {
			if !slices.Contains(ordinary, m[1]) {
				t.Errorf("%s links to %s", target, m[1])
			}
		}
	}
	for _, area := range []string{"/admin/", "/backup/", "/staging/", "/intern/", "/api/"} {
		if !strings.Contains(string(get(w, "/robots.txt", 0).Body), "Disallow: "+area+"\n") {
			t.Errorf("robots.txt does not disallow %s", area)
		}
	}
}

func TestLogin(t *testing.T) {
	w := New(testSeed, "")
	login := func(failed int, creds CredSet) Page {
		return w.Respond(Request{Method: "POST", Path: "/login", VisitorID: testVisitor, FailedLogins: failed, Credentials: creds,
			Form: url.Values{"username": {"admin"}, "password": {"admin"}}})
	}
	assertIn := func(name string, p Page) {
		t.Helper()
		_, kind, ok := w.Find(p.Header.Get("Set-Cookie"))
		if p.Status != 302 || p.Header.Get("Location") != "/intern/" || !ok || kind != CredSession || p.LoginFailed {
			t.Errorf("%s: status %d, location %q, cookie %q", name, p.Status, p.Header.Get("Location"), p.Header.Get("Set-Cookie"))
		}
	}
	assertIn("leaked credential", login(0, 1<<CredPortal))
	if p := login(0, 0); !p.LoginFailed || p.Status != 401 || p.Header.Get("Set-Cookie") != "" {
		t.Errorf("wrong password: failed=%v status=%d", p.LoginFailed, p.Status)
	}
	if !login(19, 0).LoginFailed {
		t.Error("spraying succeeded before 20 failures")
	}
	assertIn("spraying", login(49, 0))
}

func TestAccessControl(t *testing.T) {
	w := New(testSeed, "")
	if p := get(w, "/intern/", 0); p.Status != 302 || p.Header.Get("Location") != "/login" {
		t.Errorf("/intern/ without login: %d to %q", p.Status, p.Header.Get("Location"))
	}
	if p := get(w, "/intern/", 1<<CredSession); p.Status != 200 {
		t.Errorf("/intern/ with a session: %d", p.Status)
	}
	if p := get(w, "/api/v1/admin/exports", 1<<CredSession); p.Status != 401 {
		t.Errorf("admin API with only a session: %d, want 401", p.Status)
	}
	if p := get(w, "/api/v1/admin/exports", 1<<CredAPI); p.Status != 200 {
		t.Errorf("admin API with a token: %d, want 200", p.Status)
	}
}

func TestSecretsCarryCanaries(t *testing.T) {
	w := New(testSeed, "")
	for _, target := range []string{"/.env", "/config.php.bak", "/application.yml"} {
		p := get(w, target, 0)
		if id, _, ok := w.Find(string(p.Body)); !ok || id != testVisitor || p.Kind != KindSecret {
			t.Errorf("%s: canary for %q, kind %v", target, id, p.Kind)
		}
		if !strings.Contains(string(p.Body), "rotated automatically") {
			t.Errorf("%s does not explain changing credentials", target)
		}
	}
}

func TestUnknownPaths(t *testing.T) {
	w := New(testSeed, "")
	missing := 0
	for i := range 10_000 {
		p := get(w, fmt.Sprintf("/guess-%d", i), 0)
		switch p.Status {
		case 404:
			missing++
		case 200, 301, 401, 403:
		default:
			t.Fatalf("status %d", p.Status)
		}
	}
	if missing < 8500 || missing > 9100 {
		t.Errorf("%d of 10000 unknown paths were 404, want 8500 to 9100", missing)
	}
	listed := 0
	for i := range 200 {
		if get(w, fmt.Sprintf("/backup/guess-%d", i), 0).Status == 200 {
			listed++
		}
	}
	if listed > 0 {
		t.Errorf("%d guessed backup folders exist although no listing shows them", listed)
	}
}

func TestHostilePaths(t *testing.T) {
	w := New(testSeed, "")
	for _, target := range []string{"", "*", "/../../etc/passwd", "/\x00", "/\xff\xfe", "/" + strings.Repeat("a/", 4096),
		"/backup/" + strings.Repeat("x/", 4000), "/backup/?page=-1", "/backup/?page=99999999999999999999",
		"/api/v1/customers?cursor=-1", "/api/v1/customers/-5", "/api/v1/customers/<script>", "/intern/dokumente/"} {
		if p := get(w, target, everything); p.Status < 200 || p.Status > 499 {
			t.Errorf("%.40q: status %d", target, p.Status)
		}
	}
	if p := w.ErrorPage(`/<script>alert(1)</script>`, nil); strings.Contains(string(p.Body), "<script>alert") {
		t.Error("error page echoes unescaped input")
	}
}

func TestFaviconIsAnImage(t *testing.T) {
	p := get(New(testSeed, ""), "/favicon.ico", 0)
	if _, err := png.Decode(bytes.NewReader(p.Body)); err != nil || p.Header.Get("Content-Type") != "image/png" {
		t.Errorf("favicon: %v, type %s", err, p.Header.Get("Content-Type"))
	}
}

func TestLogDatesAreNotInTheFuture(t *testing.T) {
	stamp, _, _ := strings.Cut(string(New(testSeed, "").LogLine("/backup/a.log", 1_500_000)), " ")
	when, err := time.Parse(time.RFC3339, stamp)
	if err != nil || when.After(time.Now()) {
		t.Errorf("line 1500000 is dated %s (%v)", stamp, err)
	}
}

func TestBackupDatesMatchNames(t *testing.T) {
	for _, e := range New(testSeed, "").entries("/backup", 0, 0) {
		if when, _ := time.Parse("02-Jan-2006 15:04", e.modified); !e.dir && !strings.Contains(e.name, when.Format("2006-01-02")) {
			t.Errorf("%s is listed as modified %s", e.name, e.modified)
		}
	}
}

func TestFillerSize(t *testing.T) {
	if n := len(New(testSeed, "").Filler("/x", 300_000)); n < 300_000 || n > 320_000 {
		t.Errorf("asked for 300000 bytes, got %d", n)
	}
}
