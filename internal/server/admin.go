package server

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
)

func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		conns := 0
		if l := s.listener.Load(); l != nil {
			conns = l.Open()
		}
		s.metrics.write(w, conns, s.env.Slots.InUse(), s.alerter.Sent())
	})
	return mux
}

type metrics struct {
	requests, wasted, sent atomic.Int64
	dropped                atomic.Int64

	mu                      sync.Mutex
	trapCounts              map[string]int64
	unknown, susp, attacker int64
}

func newMetrics() *metrics { return &metrics{trapCounts: map[string]int64{}} }

func (m *metrics) add(trap string) {
	m.mu.Lock()
	m.trapCounts[trap]++
	m.mu.Unlock()
}

func (m *metrics) setVisitors(u, s, a int) {
	m.mu.Lock()
	m.unknown, m.susp, m.attacker = int64(u), int64(s), int64(a)
	m.mu.Unlock()
}

func (m *metrics) write(w http.ResponseWriter, connections, held int, alerts int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP honeypotey_requests_total Requests received.\nhoneypotey_requests_total %d\n", m.requests.Load())
	fmt.Fprintf(w, "honeypotey_sent_bytes_total %d\n", m.sent.Load())
	fmt.Fprintf(w, "honeypotey_wasted_seconds_total %f\n", float64(m.wasted.Load())/1e9)
	fmt.Fprintf(w, "honeypotey_log_dropped_total %d\n", m.dropped.Load())
	fmt.Fprintf(w, "honeypotey_connections %d\n", connections)
	fmt.Fprintf(w, "honeypotey_held_responses %d\n", held)
	fmt.Fprintf(w, "honeypotey_alerts_total %d\n", alerts)
	fmt.Fprintf(w, "honeypotey_visitors{stage=\"unknown\"} %d\n", m.unknown)
	fmt.Fprintf(w, "honeypotey_visitors{stage=\"suspicious\"} %d\n", m.susp)
	fmt.Fprintf(w, "honeypotey_visitors{stage=\"attacker\"} %d\n", m.attacker)
	fmt.Fprint(w, "# HELP honeypotey_trap_total Responses per trap.\n")
	if len(m.trapCounts) == 0 {
		fmt.Fprint(w, "honeypotey_trap_total{trap=\"none\"} 0\n")
	}
	for name, c := range m.trapCounts {
		fmt.Fprintf(w, "honeypotey_trap_total{trap=%q} %d\n", name, c)
	}
}
