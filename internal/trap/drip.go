package trap

import (
	"net/http"
	"time"

	"github.com/lombold/project-honeypotey/internal/world"
)

// writeBit sends one small write and reports how the response should end.
// It sets a short write deadline so a client that stops reading is dropped.
func (e *Env) sendChunk(w http.ResponseWriter, r *http.Request, p []byte) (int, string) {
	stall := e.StallTimeout
	if stall == 0 {
		stall = 30 * time.Second
	}
	if e.deadline != nil {
		e.deadline(w, e.clock().Add(stall))
	} else if rc := http.NewResponseController(w); rc != nil {
		rc.SetWriteDeadline(time.Now().Add(stall))
	}
	n, err := w.Write(p)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if err != nil || r.Context().Err() != nil {
		return n, "client_gone"
	}
	return n, ""
}

// drip sends a valuable-looking file a few bytes at a time.
func (e *Env) drip(w http.ResponseWriter, r *http.Request, j Job) Result {
	rng := e.World.Rand("drip", j.Visitor.ID, j.Path)
	body := j.Page.Body
	w.Header().Set("Content-Type", j.Page.Header.Get("Content-Type"))
	w.Header().Set("Content-Length", itoa(len(body)))
	w.WriteHeader(j.Page.Status)

	start := e.clock()
	var sent int64
	for len(body) > 0 {
		if e.clock().Sub(start) > e.MaxTime {
			return Result{Trap: "drip", Bytes: sent, Held: e.clock().Sub(start), End: "time_limit"}
		}
		step := 1 + rng.IntN(16)
		step = min(step, len(body))
		n, end := e.sendChunk(w, r, body[:step])
		sent += int64(n)
		if end != "" {
			return Result{Trap: "drip", Bytes: sent, Held: e.clock().Sub(start), End: end}
		}
		body = body[step:]
		if err := e.Sleep(r.Context(), time.Second+time.Duration(rng.Int64N(int64(2500*time.Millisecond)))); err != nil {
			return Result{Trap: "drip", Bytes: sent, Held: e.clock().Sub(start), End: "client_gone"}
		}
	}
	return Result{Trap: "drip", Bytes: sent, Held: e.clock().Sub(start), End: "complete"}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

var _ = world.KindDownload
