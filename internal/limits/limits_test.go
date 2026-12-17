package limits

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func start(t *testing.T, total, perIP int, exempt []netip.Prefix) (*Listener, chan net.Conn) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := Listen(inner, total, perIP, exempt, NewBandwidth(1e12))
	t.Cleanup(func() { l.Close() })
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	return l, accepted
}

func dial(t *testing.T, l *Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func take(t *testing.T, ch chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("connection was not accepted")
		return nil
	}
}

func assertRefused(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); err == nil || (ok && ne.Timeout()) {
		t.Fatalf("connection stayed open (err=%v)", err)
	}
}

func TestTotalLimit(t *testing.T) {
	l, accepted := start(t, 2, 100, nil)
	dial(t, l)
	first := take(t, accepted)
	dial(t, l)
	take(t, accepted)
	assertRefused(t, dial(t, l))
	if l.Open() != 2 {
		t.Errorf("Open() = %d, want 2", l.Open())
	}
	first.Close()
	dial(t, l)
	take(t, accepted)
}

func TestPerIPLimit(t *testing.T) {
	l, accepted := start(t, 10, 1, nil)
	dial(t, l)
	take(t, accepted)
	assertRefused(t, dial(t, l))
}

func TestTrustedProxyExempt(t *testing.T) {
	l, accepted := start(t, 10, 1, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	for range 3 {
		dial(t, l)
		take(t, accepted)
	}
	if l.Open() != 3 {
		t.Errorf("Open() = %d, want 3", l.Open())
	}
}

func TestCloseTwice(t *testing.T) {
	l, accepted := start(t, 2, 100, nil)
	dial(t, l)
	a := take(t, accepted)
	dial(t, l)
	take(t, accepted)
	a.Close()
	a.Close()
	if l.Open() != 1 {
		t.Errorf("Open() = %d after closing one of two twice, want 1", l.Open())
	}
}

func TestKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":             "192.0.2.7/32",
		"::ffff:192.0.2.7":      "192.0.2.7/32",
		"2001:db8:1:2:3:4:5:6":  "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::99": "2001:db8:1:2::/64",
	} {
		if got := Key(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("Key(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestBandwidth(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := Listen(inner, 10, 10, nil, NewBandwidth(8_000_000))
	defer l.Close()
	began := time.Now()
	var wg sync.WaitGroup
	for range 4 {
		c := dial(t, l)
		s, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer s.Close()
			if n, err := s.Write(make([]byte, 250_000)); n != 250_000 || err != nil {
				t.Errorf("Write = %d, %v", n, err)
			}
		}()
		go func() { defer wg.Done(); io.Copy(io.Discard, c) }()
	}
	wg.Wait()
	if d := time.Since(began); d < 800*time.Millisecond || d > 1500*time.Millisecond {
		t.Errorf("1 MB at 8 Mbit/s took %v, want 0.8s to 1.5s", d)
	}
}

func TestSlots(t *testing.T) {
	s := NewSlots(1)
	release, ok := s.TryAcquire()
	if !ok || s.InUse() != 1 {
		t.Fatalf("first acquire ok=%v in use=%d", ok, s.InUse())
	}
	if _, ok := s.TryAcquire(); ok {
		t.Error("second acquire on one slot succeeded")
	}
	release()
	release()
	if s.InUse() != 0 {
		t.Errorf("InUse() = %d after releasing, want 0", s.InUse())
	}
	if _, ok := NewSlots(0).TryAcquire(); ok {
		t.Error("acquired a slot from an empty set")
	}
}
