// Package event writes the honeypot's log and sends alerts.
package event

import (
	"bufio"
	"encoding/json"
	"io"
	"maps"
	"sync"
	"sync/atomic"
	"time"
)

const (
	queueSize     = 10_000
	maxQueueBytes = 16 << 20
)

// Logger writes one JSON object per line. A slow output never slows requests:
// entries are dropped and counted instead.
type Logger struct {
	queue   chan []byte
	waiting atomic.Int64 // bytes in the queue
	dropped atomic.Int64
	done    chan struct{}

	mu     sync.RWMutex
	closed bool
}

func NewLogger(out io.Writer) *Logger {
	l := &Logger{queue: make(chan []byte, queueSize), done: make(chan struct{})}
	go l.run(out)
	return l
}

func (l *Logger) run(out io.Writer) {
	defer close(l.done)
	w := bufio.NewWriter(out)
	for line := range l.queue {
		w.Write(line)
		l.waiting.Add(-int64(len(line)))
		if len(l.queue) == 0 {
			w.Flush()
		}
	}
	w.Flush()
}

func (l *Logger) Log(kind string, fields map[string]any) {
	entry := map[string]any{}
	maps.Copy(entry, fields)
	entry["time"], entry["event"] = time.Now().UTC().Format(time.RFC3339Nano), kind
	line, err := json.Marshal(entry)
	if err != nil {
		l.dropped.Add(1)
		return
	}
	line = append(line, '\n')

	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed || l.waiting.Load() > maxQueueBytes {
		l.dropped.Add(1)
		return
	}
	select {
	case l.queue <- line:
		l.waiting.Add(int64(len(line)))
	default:
		l.dropped.Add(1)
	}
}

// Dropped counts entries lost to a slow output.
func (l *Logger) Dropped() int64 { return l.dropped.Load() }

// Close writes what is queued. Later entries are dropped.
func (l *Logger) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.queue)
	}
	l.mu.Unlock()
	<-l.done
}
