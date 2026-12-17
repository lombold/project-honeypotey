package trap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lombold/project-honeypotey/internal/limits"
	"github.com/lombold/project-honeypotey/internal/visitor"
	"github.com/lombold/project-honeypotey/internal/world"
)

// waits records requested pauses without taking them.
type waits struct {
	mu  sync.Mutex
	all []time.Duration
}

func (w *waits) sleep(ctx context.Context, d time.Duration) error {
	w.mu.Lock()
	w.all = append(w.all, d)
	w.mu.Unlock()
	return ctx.Err()
}

func newEnv() (*Env, *waits) {
	w := &waits{}
	return &Env{World: world.New("test-seed", ""), Slots: limits.NewSlots(10), Sleep: w.sleep,
		MaxTime: 10 * time.Minute, MaxBytes: 100_000_000}, w
}

// only leaves a single trap (and timing) switched on.
func (e *Env) only(names ...string) *Env {
	e.Disabled = map[string]bool{}
	for _, n := range Names() {
		e.Disabled[n] = true
	}
	for _, n := range names {
		delete(e.Disabled, n)
	}
	return e
}

func job(stage visitor.Stage, kind world.Kind, path string) Job {
	p := world.Page{Status: 200, Kind: kind, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body: []byte("<html><main>REAL PAGE</main></html>"), Clues: []string{"/backup/", "/.env"}}
	if kind == world.KindAPI {
		p.Header.Set("Content-Type", "application/json")
		p.Body = []byte("{\n  \"real\": true\n}\n")
	}
	return Job{Page: p, Visitor: visitor.Snapshot{ID: "00112233445566ff", Stage: stage}, Path: path, Attempt: 1}
}

func request(method string) *http.Request {
	r := httptest.NewRequest(method, "/x", nil)
	r.Header.Set("Accept-Encoding", "gzip, deflate")
	return r
}

// trapped finds a path for which the environment picks the wanted trap.
func trapped(t *testing.T, e *Env, want string, stage visitor.Stage, kind world.Kind, suffix string) Job {
	t.Helper()
	for i := range 500 {
		j := job(stage, kind, fmt.Sprintf("/p%d%s", i, suffix))
		if e.Choose(request("GET"), j) == want {
			return j
		}
	}
	t.Fatalf("%s is never chosen", want)
	return Job{}
}

var allKinds = []world.Kind{world.KindNormal, world.KindNotFound, world.KindSecret, world.KindListing, world.KindDocument, world.KindAPI, world.KindLogin, world.KindDownload}

func TestChooseStages(t *testing.T) {
	e, _ := newEnv()
	for stage, allowed := range map[visitor.Stage]string{
		visitor.Unknown:    "timing",
		visitor.Suspicious: "timing flaky error redirect informational filler",
		visitor.Attacker:   strings.Join(Names(), " "),
	} {
		seen, plain, total := map[string]bool{}, 0, 0
		for i := range 1000 {
			for _, kind := range allKinds {
				got := e.Choose(request("GET"), job(stage, kind, fmt.Sprintf("/p%d.log", i)))
				seen[got] = true
				if kind == world.KindDocument {
					total++
					if got == "timing" {
						plain++
					}
				}
			}
		}
		for name := range seen {
			if !strings.Contains(allowed, name) {
				t.Errorf("%v visitors get %s", stage, name)
			}
		}
		for name := range strings.FieldsSeq(allowed) {
			if !seen[name] {
				t.Errorf("%v visitors never get %s", stage, name)
			}
		}
		want := map[visitor.Stage]float64{visitor.Unknown: 1, visitor.Suspicious: 0.5, visitor.Attacker: 0.35}[stage]
		if share := float64(plain) / float64(total); share < want-0.05 || share > want+0.05 {
			t.Errorf("%v: %.0f%% delivered plainly, want about %.0f%%", stage, share*100, want*100)
		}
	}
}

func TestChoiceIsStable(t *testing.T) {
	e, _ := newEnv()
	for i := range 100 {
		j := job(visitor.Attacker, world.KindDownload, fmt.Sprintf("/p%d.log", i))
		if a, b := e.Choose(request("GET"), j), e.Choose(request("GET"), j); a != b {
			t.Fatalf("%s: %s, then %s", j.Path, a, b)
		}
	}
}

func TestOrdinaryPagesNeverTrapped(t *testing.T) {
	e, _ := newEnv()
	for i := range 500 {
		for _, kind := range []world.Kind{world.KindNormal, world.KindNotFound} {
			if got := e.Choose(request("GET"), job(visitor.Attacker, kind, fmt.Sprintf("/p%d", i))); got != "timing" {
				t.Fatalf("kind %v got %s", kind, got)
			}
		}
		j := job(visitor.Attacker, world.KindDocument, fmt.Sprintf("/p%d", i))
		j.Page.Status = 401
		if got := e.Choose(request("GET"), j); got != "timing" {
			t.Fatalf("a 401 page got %s", got)
		}
		if got := e.Choose(request("GET"), job(visitor.Attacker, world.KindLogin, fmt.Sprintf("/p%d", i))); got == "error" {
			t.Fatal("the login page got a permanent crash")
		}
		if got := e.Choose(request("HEAD"), job(visitor.Attacker, world.KindDownload, fmt.Sprintf("/p%d.zip", i))); got != "none" {
			t.Fatalf("HEAD got %s", got)
		}
	}
}

func TestTimingRange(t *testing.T) {
	for stage, limit := range map[visitor.Stage]time.Duration{visitor.Unknown: 800 * time.Millisecond, visitor.Attacker: 2500 * time.Millisecond} {
		e, w := newEnv()
		e.only("timing")
		for range 300 {
			e.Serve(httptest.NewRecorder(), request("GET"), job(stage, world.KindNormal, "/"))
		}
		var longest time.Duration
		for _, d := range w.all {
			longest = max(longest, d)
		}
		if longest > limit || longest < limit/2 {
			t.Errorf("%v: longest pause %v, want close to %v", stage, longest, limit)
		}
	}
}

func TestFlakyRecovers(t *testing.T) {
	e, _ := newEnv()
	e.only("flaky")
	j := trapped(t, e, "flaky", visitor.Suspicious, world.KindListing, "")
	failures := 0
	for attempt := 1; attempt <= 4; attempt++ {
		rec := httptest.NewRecorder()
		j.Attempt = attempt
		e.Serve(rec, request("GET"), j)
		if rec.Code == 200 {
			if !strings.Contains(rec.Body.String(), "REAL PAGE") {
				t.Error("recovered without the real page")
			}
			break
		}
		failures++
		if (rec.Code != 502 && rec.Code != 503) || rec.Header().Get("Retry-After") != "2" {
			t.Errorf("failure: status %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
		}
	}
	if failures < 1 || failures > 3 {
		t.Errorf("%d failures, want 1 to 3", failures)
	}
}

func TestErrorShowsClues(t *testing.T) {
	e, _ := newEnv()
	e.only("error")
	rec := httptest.NewRecorder()
	res := e.Serve(rec, request("GET"), trapped(t, e, "error", visitor.Suspicious, world.KindListing, ""))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "/backup/") || res.Trap != "error" || res.End != "complete" {
		t.Errorf("status %d, result %+v, body %s", rec.Code, res, rec.Body)
	}
}

func TestMazeEnds(t *testing.T) {
	e, _ := newEnv()
	e.only("redirect")
	for range 20 {
		j := trapped(t, e, "redirect", visitor.Suspicious, world.KindListing, "")
		j.Query = "page=3"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != MazePath {
				e.Serve(w, r, j)
				return
			}
			target, left, ok := e.Resume(r.URL.Query().Get("state"))
			switch {
			case !ok:
				http.NotFound(w, r)
			case left > 0:
				next := j
				next.Page = e.NextHop(target, left)
				e.Serve(w, r, next)
			default:
				io.WriteString(w, target)
			}
		}))
		hops := 0
		client := &http.Client{CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			hops++
			if loc := r.Response.Header.Get("Location"); !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
				t.Errorf("Location %q leaves the host", loc)
			}
			return nil
		}}
		resp, err := client.Get(srv.URL + j.Path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		srv.Close()
		if want := j.Path + "?page=3"; resp.StatusCode != 200 || string(body) != want || hops < 5 || hops > 12 {
			t.Errorf("status %d, target %q (want %q), %d hops", resp.StatusCode, body, want, hops)
		}
	}
}

func TestForgedState(t *testing.T) {
	e, _ := newEnv()
	loc := e.NextHop("/backup/", 5).Header.Get("Location")
	state := strings.TrimPrefix(loc, MazePath+"?state=")
	if target, left, ok := e.Resume(state); !ok || target != "/backup/" || left != 4 {
		t.Fatalf("Resume = %q, %d, %v", target, left, ok)
	}
	for i := range len(state) - 1 {
		b := []byte(state)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		if _, _, ok := e.Resume(string(b)); ok {
			t.Errorf("accepted a state changed at %d", i)
		}
	}
	for _, s := range []string{"", "AAAA", "!!", strings.Repeat("A", 5000)} {
		if _, _, ok := e.Resume(s); ok {
			t.Errorf("accepted %.20q", s)
		}
	}
}

func TestInformational(t *testing.T) {
	e, w := newEnv()
	e.only("informational")
	j := trapped(t, e, "informational", visitor.Suspicious, world.KindListing, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.Serve(w, r, j) }))
	defer srv.Close()
	codes, link := []int{}, ""
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			codes = append(codes, code)
			link += h.Get("Link")
			return nil
		}}))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if len(codes) < 3 || len(codes) > 6 || resp.StatusCode != 200 || !strings.Contains(string(body), "REAL PAGE") {
		t.Errorf("informational codes %v, then %d", codes, resp.StatusCode)
	}
	if !strings.Contains(link, "/backup/") && !strings.Contains(link, "/.env") {
		t.Errorf("no clue in the Link header: %q", link)
	}
	if resp.Header.Get("Link") != "" {
		t.Error("the final answer repeats the hint")
	}
	for _, d := range w.all {
		if d < time.Second || d > 2*time.Second {
			t.Errorf("pause of %v, want 1 to 2 s", d)
		}
	}
	old := request("GET")
	old.ProtoMajor, old.ProtoMinor = 1, 0
	if got := e.Choose(old, j); got == "informational" {
		t.Error("an HTTP/1.0 client got 1xx responses")
	}
}

func TestFiller(t *testing.T) {
	e, _ := newEnv()
	e.only("filler")
	rec := httptest.NewRecorder()
	e.Serve(rec, request("GET"), trapped(t, e, "filler", visitor.Suspicious, world.KindAPI, ""))
	var v map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v["real"] != true {
		t.Errorf("extended JSON: %v, real=%v", err, v["real"])
	}
	if n := rec.Body.Len(); n < 300_000 || n > 750_000 {
		t.Errorf("JSON has %d bytes", n)
	}
	rec = httptest.NewRecorder()
	e.Serve(rec, request("GET"), trapped(t, e, "filler", visitor.Suspicious, world.KindDocument, ""))
	if s := rec.Body.String(); len(s) < 300_000 || !strings.Contains(s, "REAL PAGE") || !strings.HasSuffix(s, "</main></html>") {
		t.Errorf("extended page has %d bytes", len(s))
	}
}

func TestDisconnectFreesSlot(t *testing.T) {
	e, _ := newEnv()
	e.only("informational")
	inside := make(chan struct{}, 10)
	e.Sleep = func(ctx context.Context, _ time.Duration) error {
		inside <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	j := trapped(t, e, "informational", visitor.Suspicious, world.KindListing, "")
	results := make(chan Result, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { results <- e.Serve(w, r, j) }))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	go http.DefaultClient.Do(req)
	<-inside
	if e.Slots.InUse() != 1 {
		t.Errorf("%d slots in use while waiting, want 1", e.Slots.InUse())
	}
	cancel()
	select {
	case res := <-results:
		if res.End != "client_gone" || e.Slots.InUse() != 0 {
			t.Errorf("result %+v, %d slots in use", res, e.Slots.InUse())
		}
	case <-time.After(time.Second):
		t.Fatal("still waiting one second after the client left")
	}
}

func TestNoSlotServesPlain(t *testing.T) {
	e, w := newEnv()
	e.Slots = limits.NewSlots(0)
	for i := range 100 {
		rec := httptest.NewRecorder()
		res := e.Serve(rec, request("GET"), job(visitor.Attacker, world.KindDownload, fmt.Sprintf("/p%d.zip", i)))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "REAL PAGE") || res.Trap != "none" {
			t.Fatalf("status %d, %+v", rec.Code, res)
		}
	}
	if len(w.all) != 0 {
		t.Errorf("%d pauses without a free slot", len(w.all))
	}
}
