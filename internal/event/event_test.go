package event

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func TestOneLinePerEvent(t *testing.T) {
	var out buffer
	l := NewLogger(&out)
	values := []string{"a\nb\r\n", "nul\x00", "\xff\xfe", strings.Repeat("/x", 4096), " ", `"}{"`}
	for _, v := range values {
		l.Log("request", map[string]any{"path": v})
	}
	l.Close()
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(values) {
		t.Fatalf("%d lines for %d events", len(lines), len(values))
	}
	for _, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["event"] != "request" || m["time"] == "" {
			t.Errorf("bad line %.80q: %v", line, err)
		}
	}
}

func TestMasking(t *testing.T) {
	const secret = "hunter2"
	r := NewRedactor("seed")
	basic := base64.StdEncoding.EncodeToString([]byte("admin:" + secret))
	outputs := map[string]string{
		"form":         r.Body("application/x-www-form-urlencoded", []byte("username=admin&password="+secret+"&x=1")),
		"json":         r.Body("application/json", []byte(`{"username":"admin","password":"`+secret+`"}`)),
		"nested json":  r.Body("application/json; charset=utf-8", []byte(`{"a":[{"auth":{"userPassword":"`+secret+`"}}]}`)),
		"json number":  r.Body("application/json", []byte(`{"pin":1, "token":["`+secret+`"]}`)),
		"broken json":  r.Body("application/json", []byte(`{"password": "`+secret+`", `)),
		"broken form":  r.Body("", []byte("%zz;password="+secret)),
		"multipart":    r.Body("multipart/form-data; boundary=x", []byte("--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"+secret+"\r\n--x--")),
		"xml":          r.Body("text/xml", []byte("<password>"+secret+"</password>")),
		"query":        r.Query("user=admin&passwd=" + secret),
		"broken query": r.Query("%zz&password=" + secret),
	}
	h := r.Header(http.Header{"Authorization": {"Basic " + basic}, "Cookie": {"session=" + secret}, "X-Api-Key": {secret}, "Proxy-Authorization": {secret}, "Accept": {"*/*"}})
	for k, v := range h {
		outputs["header "+k] = v
	}
	for name, got := range outputs {
		if strings.Contains(got, secret) || strings.Contains(got, basic) {
			t.Errorf("%s shows the password: %s", name, got)
		}
	}
	if h["Accept"] != "*/*" || !strings.Contains(outputs["form"], "admin") || !strings.Contains(outputs["query"], "admin") {
		t.Errorf("harmless values were lost: %v", outputs)
	}
	if a := r.Secret(secret); a != r.Secret(secret) || !strings.HasPrefix(a, "hmac:") || !strings.HasSuffix(a, ",len:7") || len(a) != len("hmac:")+12+len(",len:7") {
		t.Errorf("Secret = %q", a)
	}
	if NewRedactor("other").Secret(secret) == r.Secret(secret) {
		t.Error("masked value does not depend on the seed")
	}
}

func TestBodyCut(t *testing.T) {
	r := NewRedactor("seed")
	if n := len(r.Body("text/plain", bytes.Repeat([]byte("a"), 10<<10))); n > 4096 {
		t.Errorf("logged %d bytes, want at most 4096", n)
	}
	long := strings.Repeat("a", 4080) + "&password=" + strings.Repeat("hunter2", 50)
	if got := r.Body("application/x-www-form-urlencoded", []byte("x="+long)); strings.Contains(got, "hunter2") {
		t.Error("a password at the cut is visible")
	}
}

type stuck struct{ release chan struct{} }

func (s stuck) Write(p []byte) (int, error) { <-s.release; return len(p), nil }

func TestSlowOutput(t *testing.T) {
	out := stuck{make(chan struct{})}
	l := NewLogger(out)
	began := time.Now()
	for range queueSize + 100 {
		l.Log("request", nil)
	}
	if d := time.Since(began); d > 2*time.Second {
		t.Errorf("logging waited for the output: %v", d)
	}
	if l.Dropped() == 0 {
		t.Error("no entries were dropped although the queue is full")
	}
	close(out.release)
	l.Close()
	l.Log("request", nil) // must not panic after Close
}

// receiver is a webhook stand-in that needs no network port.
type receiver struct {
	mu     sync.Mutex
	bodies []string
	fail   error
	wait   chan struct{}
}

func (r *receiver) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.wait != nil {
		<-r.wait
	}
	var b bytes.Buffer
	b.ReadFrom(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, b.String())
	if r.fail != nil {
		return nil, r.fail
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: req}, nil
}

func TestAlertOncePerHour(t *testing.T) {
	var out buffer
	l, hook := NewLogger(&out), &receiver{}
	a := NewAlerter("https://hooks.example/T0P", l)
	a.client.Transport = hook
	at := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	send := func(reason string, after time.Duration) bool {
		return a.Send(Alert{Reason: reason, VisitorID: "v1", Text: "x", Time: at.Add(after)})
	}
	got := []bool{send("attacker", 0), send("attacker", time.Minute), send("canary_used", time.Minute), send("attacker", 59*time.Minute), send("attacker", 61*time.Minute)}
	a.Close()
	want := []bool{true, false, true, false, true}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("send %d = %v, want %v", i, got[i], want[i])
		}
	}
	if len(hook.bodies) != 3 || !strings.Contains(hook.bodies[0], `"reason":"attacker"`) || !strings.Contains(hook.bodies[0], `"text":"x"`) {
		t.Errorf("webhook received %v", hook.bodies)
	}
}

func TestAlertFailure(t *testing.T) {
	var out buffer
	l, hook := NewLogger(&out), &receiver{fail: http.ErrServerClosed, wait: make(chan struct{})}
	a := NewAlerter("https://hooks.example/T0P", l)
	a.client.Transport = hook
	began := time.Now()
	for i := range 300 {
		a.Send(Alert{Reason: "attacker", VisitorID: string(rune(i)), Time: began})
	}
	if d := time.Since(began); d > time.Second {
		t.Errorf("a dead webhook blocked Send for %v", d)
	}
	close(hook.wait)
	a.Close()
	l.Close()
	if s := out.String(); !strings.Contains(s, "alert_failed") || strings.Contains(s, "T0P") {
		t.Errorf("log should report the failure without the URL: %.300s", s)
	}
}

func TestNoWebhook(t *testing.T) {
	l := NewLogger(&buffer{})
	a := NewAlerter("", l)
	if a.Send(Alert{Reason: "attacker", VisitorID: "v", Time: time.Now()}) {
		t.Error("an alert was sent without a webhook")
	}
	a.Close()
}
