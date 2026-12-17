package trap

import (
	"net/http"
	"time"
)

const endlessRate = 256 << 10 // bytes per second, paced in slices

// endless streams a log, CSV or SQL export that never ends on its own.
func (e *Env) endless(w http.ResponseWriter, r *http.Request, j Job) Result {
	w.Header().Set("Content-Type", j.Page.Header.Get("Content-Type"))
	if cd := j.Page.Header.Get("Content-Disposition"); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.WriteHeader(j.Page.Status)

	inner := trimArchiveExt(j.Path)
	start := e.clock()
	var sent int64
	for line := 0; ; line++ {
		if sent >= e.MaxBytes {
			return Result{Trap: "endless", Bytes: sent, Held: e.clock().Sub(start), End: "byte_limit"}
		}
		if e.clock().Sub(start) > e.MaxTime {
			return Result{Trap: "endless", Bytes: sent, Held: e.clock().Sub(start), End: "time_limit"}
		}
		n, end := e.sendChunk(w, r, e.World.LogLine(inner, line))
		sent += int64(n)
		if end != "" {
			return Result{Trap: "endless", Bytes: sent, Held: e.clock().Sub(start), End: end}
		}
		// pace to roughly endlessRate without a real clock in tests
		if e.now == nil && line%64 == 63 {
			if err := e.Sleep(r.Context(), 64*int64ToDuration(n)*time.Second/endlessRate); err != nil {
				return Result{Trap: "endless", Bytes: sent, Held: e.clock().Sub(start), End: "client_gone"}
			}
		}
	}
}

func int64ToDuration(n int) time.Duration { return time.Duration(n) }

func trimArchiveExt(p string) string {
	for _, ext := range []string{".gz", ".zip"} {
		if hasSuffix(p, ext) {
			return p[:len(p)-len(ext)]
		}
	}
	return p
}

type ctxErr interface{ Err() error }
