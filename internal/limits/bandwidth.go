package limits

import (
	"sync"
	"time"
)

// Bandwidth spreads all writers over one shared send rate.
type Bandwidth struct {
	perByte float64 // nanoseconds
	mu      sync.Mutex
	next    time.Time
}

func NewBandwidth(bitsPerSecond int64) *Bandwidth {
	return &Bandwidth{perByte: 8e9 / float64(bitsPerSecond)}
}

// Wait reserves the next n bytes of send time and sleeps until they are due.
func (b *Bandwidth) Wait(n int) {
	b.mu.Lock()
	now := time.Now()
	if b.next.Before(now) {
		b.next = now
	}
	due := b.next
	b.next = b.next.Add(time.Duration(float64(n) * b.perByte))
	b.mu.Unlock()
	time.Sleep(time.Until(due))
}
