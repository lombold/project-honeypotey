// Package limits keeps the honeypot from exhausting its own host.
package limits

import (
	"net"
	"net/netip"
	"sync"
)

// Key groups addresses that belong to one client: an IPv4 address or an IPv6 /64.
func Key(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

// Contains reports whether any prefix holds the address.
func Contains(ps []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Listener closes connections beyond a total or per-client limit and shares
// one bandwidth budget between the rest.
type Listener struct {
	net.Listener
	total, perIP int
	exempt       []netip.Prefix
	bw           *Bandwidth

	mu    sync.Mutex
	open  int
	byKey map[netip.Prefix]int
}

func Listen(inner net.Listener, total, perIP int, exempt []netip.Prefix, bw *Bandwidth) *Listener {
	return &Listener{Listener: inner, total: total, perIP: perIP, exempt: exempt, bw: bw, byKey: map[netip.Prefix]int{}}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var key netip.Prefix // stays invalid for exempt clients
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && !Contains(l.exempt, ap.Addr()) {
			key = Key(ap.Addr())
		}
		if l.admit(key) {
			return &conn{Conn: c, l: l, key: key}, nil
		}
		c.Close()
	}
}

// Open returns the number of open connections.
func (l *Listener) Open() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open
}

func (l *Listener) admit(key netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= l.total || (key.IsValid() && l.byKey[key] >= l.perIP) {
		return false
	}
	l.open++
	if key.IsValid() {
		l.byKey[key]++
	}
	return true
}

func (l *Listener) leave(key netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if key.IsValid() {
		if l.byKey[key]--; l.byKey[key] == 0 {
			delete(l.byKey, key)
		}
	}
}

type conn struct {
	net.Conn
	l    *Listener
	key  netip.Prefix
	once sync.Once
}

func (c *conn) Close() error {
	c.once.Do(func() { c.l.leave(c.key) })
	return c.Conn.Close()
}

// Write sends in small pieces so that one connection cannot starve the others.
func (c *conn) Write(b []byte) (int, error) {
	const piece = 16 << 10
	sent := 0
	for len(b) > 0 {
		p := b[:min(piece, len(b))]
		c.l.bw.Wait(len(p))
		n, err := c.Conn.Write(p)
		sent += n
		if err != nil {
			return sent, err
		}
		b = b[len(p):]
	}
	return sent, nil
}
