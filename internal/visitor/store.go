// Package visitor recognises clients, links their addresses and scores them.
package visitor

import (
	"container/list"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lombold/project-honeypotey/internal/limits"
	"github.com/lombold/project-honeypotey/internal/world"
)

// Bounds per visitor, so that no one can make us remember without limit.
const (
	maxIPs       = 20
	maxAgents    = 10
	maxAgentLen  = 200
	maxAttempts  = 64
	maxAliases   = 256
	maxSummaries = 10_000
)

type Observation struct {
	Addr                   netip.Addr
	Time                   time.Time
	UserAgent, Path, Query string
	Body                   []byte
	CanaryOwner            string // visitor the presented credential was issued to
	CanaryKind             world.CredKind
}

func (o Observation) sessionOnly() bool { return o.CanaryKind == world.CredSession }

type Snapshot struct {
	ID              string
	Stage, Previous Stage
	Signals         []string // all evidence so far
	NewSignals      []string // evidence since the last request
	LinkedIPs       []netip.Addr
	NewlyLinked     bool
	FailedLogins    int
}

type Outcome struct {
	Status      int
	LoginFailed bool
	Bytes       int64
	Held        time.Duration
}

type Summary struct {
	ID                       string
	First, Last              time.Time
	IPs, UserAgents, Signals []string
	Stage                    Stage
	Requests, Bytes          int64
	Wasted                   time.Duration
}

type record struct {
	id       string
	ids      []string       // id and the ids of visitors merged into this one
	keys     []netip.Prefix // address blocks that lead here
	element  *list.Element
	last     time.Time
	score    int
	signals  []string
	fresh    []string // not yet reported
	reported Stage
	secrets  []uint64
	failed   int
	attempts map[uint64]int
	rhythm   rhythm
	misses   misses

	// the current visit
	first           time.Time
	requests, bytes int64
	wasted          time.Duration
	ips             []netip.Addr
	agents          []string
}

type Store struct {
	world          *world.World
	max            int
	stageTTL, idle time.Duration
	hash           maphash.Seed

	mu       sync.Mutex
	byKey    map[netip.Prefix]*record
	byID     map[string]*record
	order    *list.List // most recently seen first
	finished []Summary
}

func NewStore(w *world.World, max int, stageTTL, idle time.Duration) *Store {
	return &Store{world: w, max: max, stageTTL: stageTTL, idle: idle, hash: maphash.MakeSeed(),
		byKey: map[netip.Prefix]*record{}, byID: map[string]*record{}, order: list.New()}
}

// Observe records a request and returns what is known about its sender.
func (s *Store) Observe(o Observation) Snapshot {
	found := contentSignals(o) // the expensive part, done without the lock

	s.mu.Lock()
	defer s.mu.Unlock()
	r, linked := s.resolve(o)
	if o.Time.Sub(r.last) > s.idle {
		s.endVisit(r)
	}
	if !r.last.IsZero() && o.Time.Sub(r.last) > s.stageTTL {
		s.forgetScore(r)
	}
	if r.first.IsZero() {
		r.first = o.Time
	}
	r.last = o.Time
	s.order.MoveToFront(r.element)
	r.requests++
	if len(r.ips) < maxIPs && !slices.Contains(r.ips, o.Addr) {
		r.ips = append(r.ips, o.Addr)
	}
	agent := strings.Clone(o.UserAgent[:min(len(o.UserAgent), maxAgentLen)])
	if len(r.agents) < maxAgents && !slices.Contains(r.agents, agent) {
		r.agents = append(r.agents, agent)
	}

	found = append(found, r.rhythm.add(o.Time)...)
	if slices.Contains(found, "secret_probe") && len(r.secrets) < 5 {
		if h := maphash.String(s.hash, o.Path); !slices.Contains(r.secrets, h) {
			r.secrets = append(r.secrets, h)
		}
		if len(r.secrets) == 5 {
			found = append(found, "secret_sweep")
		}
	}
	r.addSignals(found...)

	snap := Snapshot{ID: r.id, Stage: stageFor(r.score), Previous: r.reported, Signals: slices.Clone(r.signals),
		NewSignals: r.fresh, LinkedIPs: slices.Clone(r.ips), NewlyLinked: linked, FailedLogins: r.failed}
	r.fresh, r.reported = nil, snap.Stage
	return snap
}

func (r *record) addSignals(names ...string) {
	for _, name := range names {
		if !slices.Contains(r.signals, name) {
			r.signals = append(r.signals, name)
			r.fresh = append(r.fresh, name)
			r.score += points[name]
		}
	}
}

// resolve finds or creates the sender's record. A credential issued to someone
// else proves that both addresses belong to the same visitor.
func (s *Store) resolve(o Observation) (r *record, linked bool) {
	key := limits.Key(o.Addr)
	own := s.world.VisitorID(key)
	current := s.byKey[key]
	if o.CanaryOwner == "" {
		if current == nil {
			current = s.byID[own]
			if current == nil {
				current = s.create(own)
			}
			s.attach(current, key)
		}
		return current, false
	}

	owner := s.byID[o.CanaryOwner]
	if owner == nil {
		owner = s.create(o.CanaryOwner)
	}
	if current == owner {
		return owner, false
	}
	if current != nil {
		s.merge(owner, current)
	}
	s.attach(owner, key)
	return owner, own != o.CanaryOwner
}

func (s *Store) create(id string) *record {
	for s.order.Len() >= s.max {
		s.remove(s.order.Back().Value.(*record))
	}
	r := &record{id: id, ids: []string{id}}
	r.element = s.order.PushFront(r)
	s.byID[id] = r
	return r
}

func (s *Store) attach(r *record, key netip.Prefix) {
	if slices.Contains(r.keys, key) {
		return
	}
	if len(r.keys) >= maxAliases {
		delete(s.byKey, r.keys[0])
		r.keys = slices.Delete(r.keys, 0, 1)
	}
	r.keys = append(r.keys, key)
	s.byKey[key] = r
}

func (s *Store) merge(into, from *record) {
	s.order.Remove(from.element)
	for _, id := range from.ids {
		if len(into.ids) < maxAliases {
			into.ids = append(into.ids, id)
			s.byID[id] = into
		} else {
			delete(s.byID, id)
		}
	}
	for _, key := range from.keys {
		delete(s.byKey, key)
		s.attach(into, key)
	}
	into.addSignals(from.signals...)
	into.failed += from.failed
	into.requests += from.requests
	into.bytes += from.bytes
	into.wasted += from.wasted
	if into.first.IsZero() || (!from.first.IsZero() && from.first.Before(into.first)) {
		into.first = from.first
	}
	if from.last.After(into.last) {
		into.last = from.last
	}
	for _, ip := range from.ips {
		if len(into.ips) < maxIPs && !slices.Contains(into.ips, ip) {
			into.ips = append(into.ips, ip)
		}
	}
	for _, a := range from.agents {
		if len(into.agents) < maxAgents && !slices.Contains(into.agents, a) {
			into.agents = append(into.agents, a)
		}
	}
}

func (s *Store) remove(r *record) {
	s.endVisit(r)
	s.order.Remove(r.element)
	for _, id := range r.ids {
		delete(s.byID, id)
	}
	for _, key := range r.keys {
		delete(s.byKey, key)
	}
}

func (s *Store) forgetScore(r *record) {
	r.score, r.signals, r.fresh, r.reported = 0, nil, nil, Unknown
	r.secrets, r.failed, r.attempts = nil, 0, nil
	r.rhythm, r.misses = rhythm{}, misses{}
}

// endVisit queues a summary and starts counting anew.
func (s *Store) endVisit(r *record) {
	if r.requests == 0 {
		return
	}
	if len(s.finished) < maxSummaries {
		sum := Summary{ID: r.id, First: r.first, Last: r.last, UserAgents: r.agents, Signals: slices.Clone(r.signals),
			Stage: stageFor(r.score), Requests: r.requests, Bytes: r.bytes, Wasted: r.wasted}
		for _, ip := range r.ips {
			sum.IPs = append(sum.IPs, ip.String())
		}
		s.finished = append(s.finished, sum)
	}
	r.first, r.requests, r.bytes, r.wasted, r.ips, r.agents = time.Time{}, 0, 0, 0, nil, nil
}

// Finish records how a response went.
func (s *Store) Finish(id string, t time.Time, o Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byID[id]
	if r == nil {
		return
	}
	if t.After(r.last) {
		r.last = t
	}
	r.bytes += o.Bytes
	r.wasted += o.Held
	if o.LoginFailed {
		r.failed++
	}
	if o.Status == 404 && r.misses.add(t) {
		r.addSignals("many_404")
	}
}

// Attempt counts how often a visitor has asked for a path.
func (s *Store) Attempt(id, path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byID[id]
	if r == nil {
		return 1
	}
	h := maphash.String(s.hash, path)
	if r.attempts == nil {
		r.attempts = map[uint64]int{}
	}
	if _, known := r.attempts[h]; !known && len(r.attempts) >= maxAttempts {
		for old := range r.attempts {
			delete(r.attempts, old)
			break
		}
	}
	r.attempts[h]++
	return r.attempts[h]
}

// Sweep returns summaries of visits that have ended and drops old visitors.
func (s *Store) Sweep(now time.Time) []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.order.Back(); e != nil; {
		r, newer := e.Value.(*record), e.Prev()
		if now.Sub(r.last) > s.idle {
			s.endVisit(r)
		}
		if now.Sub(r.last) > s.stageTTL {
			s.remove(r)
		}
		e = newer
	}
	return s.take()
}

// Drain ends all visits, for use at shutdown.
func (s *Store) Drain() []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.order.Back(); e != nil; e = e.Prev() {
		s.endVisit(e.Value.(*record))
	}
	return s.take()
}

func (s *Store) take() []Summary {
	out := s.finished
	s.finished = nil
	return out
}

// Counts returns the number of remembered visitors per stage.
func (s *Store) Counts() map[Stage]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[Stage]int{}
	for e := s.order.Front(); e != nil; e = e.Next() {
		out[stageFor(e.Value.(*record).score)]++
	}
	return out
}
