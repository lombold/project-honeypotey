// Package server wires the pipeline together and runs the HTTP listeners.
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lombold/project-honeypotey/internal/config"
	"github.com/lombold/project-honeypotey/internal/event"
	"github.com/lombold/project-honeypotey/internal/limits"
	"github.com/lombold/project-honeypotey/internal/trap"
	"github.com/lombold/project-honeypotey/internal/visitor"
	"github.com/lombold/project-honeypotey/internal/world"
)

type Server struct {
	cfg     config.Config
	world   *world.World
	store   *visitor.Store
	logger  *event.Logger
	redact  *event.Redactor
	alerter *event.Alerter
	env     *trap.Env
	bw      *limits.Bandwidth
	metrics *metrics

	lastIP   atomic.Pointer[string] // for tests
	tlsSrv   *http.Server
	listener atomic.Pointer[limits.Listener]
	closed   sync.Once
}

func New(cfg config.Config, logOut io.Writer) (*Server, error) {
	w := world.New(cfg.Seed, cfg.CompanyName)
	logger := event.NewLogger(logOut)
	s := &Server{
		cfg:     cfg,
		world:   w,
		store:   visitor.NewStore(w, cfg.MaxVisitors, cfg.StageTTL, cfg.VisitIdle),
		logger:  logger,
		redact:  event.NewRedactor(cfg.Seed),
		alerter: event.NewAlerter(cfg.WebhookURL, logger),
		bw:      limits.NewBandwidth(cfg.BandwidthBits),
		metrics: newMetrics(),
	}
	s.env = &trap.Env{
		World: w, Slots: limits.NewSlots(cfg.MaxHeld), Sleep: sleep,
		MaxTime: cfg.MaxResponseTime, MaxBytes: cfg.MaxResponseBytes, Disabled: cfg.DisabledTraps,
	}
	logger.Log("start", map[string]any{"company": w.Company, "seed_generated": cfg.SeedGenerated})
	return s, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	addr := s.clientIP(r)
	ipStr := addr.String()
	s.lastIP.Store(&ipStr)
	s.metrics.requests.Add(1)

	body := s.readBody(r)
	form := parseForm(r, body)
	owner, kind, _ := s.world.Find(credentialText(r, body))

	ignored := limits.Contains(s.cfg.IgnoreIPs, addr)

	// maze is true, with the real destination path, for a /sso/continue hop.
	page, maze, mazeTarget := s.pageFor(r, body, form, s.world.VisitorID(limits.Key(addr)), 0)

	fields := map[string]any{
		"ip": ipStr, "method": r.Method, "path": cut(r.URL.Path, 2048), "query": s.redact.Query(r.URL.RawQuery),
		"user_agent": cut(r.UserAgent(), 400), "status": page.Status,
	}
	if maze {
		fields["maze_target"] = cut(mazeTarget, 2048)
	}

	// Ignored addresses (the operator's own scanners) are logged, served the
	// plain page, and never trapped, delayed or scored.
	if ignored {
		fields["ignored"] = true
		n := writePage(w, page)
		fields["status"] = page.Status
		s.metrics.sent.Add(n)
		s.logger.Log("request", fields)
		return
	}

	snap := s.store.Observe(visitor.Observation{
		Addr: addr, Time: time.Now(), UserAgent: r.UserAgent(), Path: r.URL.Path, Query: r.URL.RawQuery,
		Body: body, CanaryOwner: owner, CanaryKind: kind,
	})
	// FailedLogins and attempt count come from the store, so rebuild the page
	// only for the login path, where it matters.
	if r.URL.Path == "/login" && r.Method == http.MethodPost {
		page, _, _ = s.pageFor(r, body, form, snap.ID, snap.FailedLogins)
		fields["status"] = page.Status
	}

	fields["visitor"] = snap.ID
	if len(snap.LinkedIPs) > 1 {
		fields["linked_ips"] = ipList(snap.LinkedIPs)
	}
	s.logger.Log("request", fields)
	s.reactToSignals(snap, ipStr)

	// A maze hop is the trap, so deliver it plainly without re-trapping.
	if maze {
		n := writePage(w, page)
		s.metrics.sent.Add(n)
		s.store.Finish(snap.ID, time.Now(), visitor.Outcome{Status: page.Status, Bytes: n})
		return
	}

	job := trap.Job{Page: page, Visitor: snap, Path: r.URL.Path, Query: r.URL.RawQuery, Attempt: s.store.Attempt(snap.ID, r.URL.Path)}
	chosen := s.env.Choose(r, job)
	res := s.env.Serve(w, r, job)
	s.metrics.add(res.Trap)
	s.metrics.wasted.Add(int64(res.Held))
	s.metrics.sent.Add(res.Bytes)
	s.store.Finish(snap.ID, time.Now(), visitor.Outcome{Status: page.Status, LoginFailed: page.LoginFailed, Bytes: res.Bytes, Held: res.Held})
	if res.Trap != "none" && res.Trap != "timing" {
		s.logger.Log("trap_result", map[string]any{"visitor": snap.ID, "path": cut(r.URL.Path, 2048), "trap": res.Trap, "chosen": chosen, "bytes": res.Bytes, "held_ms": res.Held.Milliseconds(), "end": res.End})
	}
}

// pageFor builds the page for a request. For a /sso/continue maze hop it
// resolves the signed state: another redirect while hops remain, otherwise the
// real target page. maze is true for a maze hop, with the target's path.
func (s *Server) pageFor(r *http.Request, body []byte, form url.Values, visitorID string, failedLogins int) (page world.Page, maze bool, target string) {
	if r.URL.Path == trap.MazePath {
		tgt, left, ok := s.env.Resume(r.URL.Query().Get("state"))
		if !ok {
			return world.NotFound(), true, ""
		}
		if left > 0 {
			return s.env.NextHop(tgt, left), true, tgt
		}
		tp, tq, _ := strings.Cut(tgt, "?")
		q, _ := url.ParseQuery(tq)
		return s.world.Respond(world.Request{Method: http.MethodGet, Path: tp, Query: q,
			VisitorID: visitorID, Credentials: presented(r, s.world, body)}), true, tgt
	}
	return s.world.Respond(world.Request{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Form: form,
		VisitorID: visitorID, Credentials: presented(r, s.world, body), FailedLogins: failedLogins,
	}), false, ""
}

// MazeHop returns the path of a maze hop with the given hops remaining, for tests.
func (s *Server) MazeHop(target string, hops int) string {
	return s.env.NextHop(target, hops).Header.Get("Location")
}

func writePage(w http.ResponseWriter, p world.Page) int64 {
	for k, vs := range p.Header {
		w.Header()[k] = vs
	}
	if p.Status == 0 {
		p.Status = 200
	}
	w.WriteHeader(p.Status)
	n, _ := w.Write(p.Body)
	return int64(n)
}

func (s *Server) reactToSignals(snap visitor.Snapshot, ip string) {
	if snap.Stage != snap.Previous {
		s.logger.Log("stage_change", map[string]any{"visitor": snap.ID, "from": snap.Previous.String(), "to": snap.Stage.String(), "signals": snap.Signals})
	}
	for _, sig := range snap.NewSignals {
		if sig == "canary_used" {
			s.logger.Log("canary_used", map[string]any{"visitor": snap.ID, "ips": ipList(snap.LinkedIPs)})
			s.alerter.Send(event.Alert{Reason: "canary_used", VisitorID: snap.ID, Text: "Canary credential reused: visitor " + snap.ID, IPs: ipList(snap.LinkedIPs), Evidence: snap.Signals, Time: time.Now()})
		}
	}
	if snap.Stage == visitor.Attacker && snap.Previous != visitor.Attacker {
		s.alerter.Send(event.Alert{Reason: "attacker", VisitorID: snap.ID, Text: "Visitor " + snap.ID + " is now classed as an attacker", IPs: ipList(snap.LinkedIPs), Evidence: snap.Signals, Time: time.Now()})
	}
}

// clientIP returns the sender's address: the right-most X-Forwarded-For entry
// only when the direct peer is a trusted proxy, otherwise the peer itself.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	peer := peerAddr(r.RemoteAddr)
	if limits.Contains(s.cfg.TrustedProxies, peer) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.Unmap()
			}
		}
	}
	return peer
}

func peerAddr(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(remote); err == nil {
		return a.Unmap()
	}
	return netip.IPv4Unspecified()
}

func (s *Server) lastClientIP() string {
	if p := s.lastIP.Load(); p != nil {
		return *p
	}
	return ""
}

func (s *Server) readBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxRequestBody))
	io.Copy(io.Discard, r.Body)
	return b
}

func parseForm(r *http.Request, body []byte) url.Values {
	if r.Method != http.MethodPost {
		return nil
	}
	ct := r.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	if strings.TrimSpace(ct) != "application/x-www-form-urlencoded" {
		return nil
	}
	v, _ := url.ParseQuery(string(body))
	return v
}

// credentialText gathers everywhere a credential might hide.
func credentialText(r *http.Request, body []byte) string {
	var b strings.Builder
	b.WriteString(r.URL.Path)
	b.WriteByte('\n')
	b.WriteString(r.URL.RawQuery)
	b.WriteByte('\n')
	for _, c := range r.Cookies() {
		b.WriteString(c.Value)
		b.WriteByte('\n')
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		b.WriteString(auth)
		b.WriteByte('\n')
		if rest, ok := strings.CutPrefix(auth, "Basic "); ok {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
				b.Write(dec)
				b.WriteByte('\n')
			}
		}
	}
	b.Write(body)
	return b.String()
}

// presented reports which credential kinds the request carried.
func presented(r *http.Request, w *world.World, body []byte) world.CredSet {
	var set world.CredSet
	if _, kind, ok := w.Find(credentialText(r, body)); ok {
		set |= 1 << kind
	}
	if c, err := r.Cookie("session"); err == nil {
		if _, kind, ok := w.Find(c.Value); ok {
			set |= 1 << kind
		}
	}
	return set
}

func ipList(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Flush gives queued alerts and log lines time to be delivered, for tests.
func (s *Server) Flush() { time.Sleep(50 * time.Millisecond) }

func (s *Server) setAlertTransport(rt http.RoundTripper) { s.alerter.SetTransport(rt) }

func (s *Server) Close() {
	s.closed.Do(func() {
		for _, sum := range s.store.Drain() {
			s.logSummary(sum)
		}
		s.alerter.Close()
		s.logger.Close()
	})
}

func (s *Server) logSummary(sum visitor.Summary) {
	s.logger.Log("visit_summary", map[string]any{
		"visitor": sum.ID, "first": sum.First.UTC().Format(time.RFC3339), "last": sum.Last.UTC().Format(time.RFC3339),
		"ips": sum.IPs, "user_agents": sum.UserAgents, "stage": sum.Stage.String(), "signals": sum.Signals,
		"requests": sum.Requests, "bytes": sum.Bytes, "wasted_seconds": sum.Wasted.Seconds(),
	})
}

// Run starts the listeners and sweeps visits until the context is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.listen(s.cfg.Addr)
	if err != nil {
		return err
	}
	public := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	public.Protocols = new(http.Protocols)
	public.Protocols.SetHTTP1(true)

	admin := &http.Server{Addr: s.cfg.AdminAddr, Handler: s.AdminHandler(), ReadHeaderTimeout: 5 * time.Second}

	errc := make(chan error, 3)
	go func() { errc <- public.Serve(ln) }()
	go func() { errc <- admin.ListenAndServe() }()
	if s.cfg.TLSAddr != "" {
		tlsLn, err := s.listen(s.cfg.TLSAddr)
		if err != nil {
			return err
		}
		cert, err := s.certificate()
		if err != nil {
			return err
		}
		tlsSrv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
			IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		tlsSrv.Protocols = new(http.Protocols)
		tlsSrv.Protocols.SetHTTP1(true)
		s.tlsSrv = tlsSrv
		go func() {
			l := tls.NewListener(tlsLn, &tls.Config{Certificates: []tls.Certificate{cert}})
			errc <- tlsSrv.Serve(l)
		}()
	}

	stop := make(chan struct{})
	go s.sweepLoop(ctx, stop)

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	close(stop)
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	public.Shutdown(shutCtx)
	admin.Shutdown(shutCtx)
	if s.tlsSrv != nil {
		s.tlsSrv.Shutdown(shutCtx)
	}
	s.Close()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) listen(addr string) (net.Listener, error) {
	inner, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := limits.Listen(inner, s.cfg.MaxConns, s.cfg.MaxConnsPerIP, s.cfg.TrustedProxies, s.bw)
	s.listener.CompareAndSwap(nil, l)
	return l, nil
}

func (s *Server) sweepLoop(ctx context.Context, stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case now := <-t.C:
			for _, sum := range s.store.Sweep(now) {
				s.logSummary(sum)
			}
			c := s.store.Counts()
			s.metrics.setVisitors(c[visitor.Unknown], c[visitor.Suspicious], c[visitor.Attacker])
			s.metrics.dropped.Store(s.logger.Dropped())
		}
	}
}

// certificate makes a throwaway self-signed certificate when none is given.
func (s *Server) certificate() (tls.Certificate, error) {
	if s.cfg.TLSCert != "" {
		return tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: s.world.Company},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
