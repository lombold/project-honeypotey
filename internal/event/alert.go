package event

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

type Alert struct {
	Reason    string    `json:"reason"`
	VisitorID string    `json:"visitor"`
	Text      string    `json:"text"` // the field chat webhooks display
	IPs       []string  `json:"ips"`
	Evidence  []string  `json:"evidence"`
	Time      time.Time `json:"time"`
}

const alertQuiet = time.Hour

// Alerter posts alerts to a webhook: at most one per visitor, reason and hour.
type Alerter struct {
	url    string
	log    *Logger
	client *http.Client
	queue  chan Alert
	done   chan struct{}
	sent   atomic.Int64

	mu     sync.Mutex
	last   map[[2]string]time.Time
	closed bool
}

func NewAlerter(target string, log *Logger) *Alerter {
	a := &Alerter{url: target, log: log, queue: make(chan Alert, 100), done: make(chan struct{}), last: map[[2]string]time.Time{},
		client: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
	go a.run()
	return a
}

// Send queues an alert without waiting. It reports whether one will be sent.
func (a *Alerter) Send(alert Alert) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := [2]string{alert.VisitorID, alert.Reason}
	if last, ok := a.last[key]; a.url == "" || a.closed || (ok && alert.Time.Sub(last) < alertQuiet) {
		return false
	}
	select {
	case a.queue <- alert:
	default:
		return false
	}
	if len(a.last) > 10_000 {
		for k, t := range a.last {
			if alert.Time.Sub(t) >= alertQuiet {
				delete(a.last, k)
			}
		}
	}
	a.last[key] = alert.Time
	return true
}

// Sent counts alerts the webhook accepted.
func (a *Alerter) Sent() int64 { return a.sent.Load() }

func (a *Alerter) run() {
	defer close(a.done)
	for alert := range a.queue {
		if err := a.post(alert); err != nil {
			a.log.Log("alert_failed", map[string]any{"reason": alert.Reason, "visitor": alert.VisitorID, "error": err.Error()})
			continue
		}
		a.sent.Add(1)
	}
}

func (a *Alerter) post(alert Alert) error {
	body, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	resp, err := a.client.Post(a.url, "application/json", bytes.NewReader(body))
	if err != nil {
		var ue *url.Error // its text contains the webhook URL, which may hold a token
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errors.New("webhook answered " + resp.Status)
	}
	return nil
}

// Close sends what is queued.
func (a *Alerter) Close() {
	a.mu.Lock()
	if !a.closed {
		a.closed = true
		close(a.queue)
	}
	a.mu.Unlock()
	<-a.done
}

// SetTransport replaces the HTTP transport, for tests.
func (a *Alerter) SetTransport(rt http.RoundTripper) { a.client.Transport = rt }
