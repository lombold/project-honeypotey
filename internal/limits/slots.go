package limits

import "sync"

// Slots caps how many responses are held slow at once.
type Slots struct{ ch chan struct{} }

func NewSlots(n int) *Slots { return &Slots{ch: make(chan struct{}, n)} }

// TryAcquire never waits. Calling release more than once is safe.
func (s *Slots) TryAcquire() (release func(), ok bool) {
	select {
	case s.ch <- struct{}{}:
		return sync.OnceFunc(func() { <-s.ch }), true
	default:
		return nil, false
	}
}

func (s *Slots) InUse() int { return len(s.ch) }
