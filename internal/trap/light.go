package trap

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lombold/project-honeypotey/internal/visitor"
	"github.com/lombold/project-honeypotey/internal/world"
)

// MazePath is where redirect hops point.
const MazePath = "/sso/continue"

const fillerTarget = 450_000

// Serve delivers the job through its chosen trap and reports the result.
func (e *Env) Serve(w http.ResponseWriter, r *http.Request, j Job) Result {
	return e.serveAs(w, r, j, e.Choose(r, j))
}

// serveAs delivers the job through the named trap. "none" and "timing" need no
// slot; every other trap holds one while it runs.
func (e *Env) serveAs(w http.ResponseWriter, r *http.Request, j Job, name string) Result {
	if name == "none" {
		return e.plain(w, j, "none")
	}
	release, ok := e.Slots.TryAcquire()
	if !ok {
		return e.plain(w, j, "none")
	}
	defer release()
	switch name {
	case "timing":
		if err := e.pause(r, j); err != nil {
			return Result{Trap: name, End: "client_gone"}
		}
		return e.plain(w, j, name)
	case "flaky":
		return e.flaky(w, j)
	case "error":
		return e.serveError(w, j)
	case "redirect":
		return e.redirect(w, j)
	case "informational":
		return e.informational(w, r, j)
	case "filler":
		return e.filler(w, r, j)
	case "drip":
		return e.drip(w, r, j)
	case "endless":
		return e.endless(w, r, j)
	case "bomb":
		return e.bomb(w, r, j)
	}
	return e.plain(w, j, "none")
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

func (e *Env) plain(w http.ResponseWriter, j Job, name string) Result {
	n := writePage(w, j.Page)
	return Result{Trap: name, Bytes: n, End: "complete"}
}

// pause sleeps for a stage-dependent random time.
func (e *Env) pause(r *http.Request, j Job) error {
	limit := 2500 * time.Millisecond
	if j.Visitor.Stage == visitor.Unknown {
		limit = 800 * time.Millisecond
	}
	rng := e.World.Rand("timing", j.Visitor.ID, j.Path, strconv.Itoa(j.Attempt))
	return e.Sleep(r.Context(), time.Duration(rng.Int64N(int64(limit))))
}

func (e *Env) flaky(w http.ResponseWriter, j Job) Result {
	rng := e.World.Rand("flaky", j.Visitor.ID, j.Path)
	failures := 1 + rng.IntN(3)
	if j.Attempt > failures {
		return e.plain(w, j, "flaky")
	}
	status := []int{http.StatusBadGateway, http.StatusServiceUnavailable}[rng.IntN(2)]
	w.Header().Set("Retry-After", "2")
	page := world.Page{Status: status, Header: w.Header(), Body: []byte(fmt.Sprintf("<html><body><h1>%d</h1><p>Der Dienst ist vorübergehend überlastet. Bitte versuchen Sie es erneut.</p></body></html>\n", status))}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	n := writePage(w, page)
	return Result{Trap: "flaky", Bytes: n, End: "complete"}
}

func (e *Env) serveError(w http.ResponseWriter, j Job) Result {
	n := writePage(w, e.World.ErrorPage(j.Path, j.Page.Clues))
	return Result{Trap: "error", Bytes: n, End: "complete"}
}

// --- redirect maze -------------------------------------------------------

func (e *Env) mac(state string) []byte {
	m := hmac.New(sha256.New, e.World.MAC("maze"))
	m.Write([]byte(state))
	return m.Sum(nil)[:8]
}

func (e *Env) sign(target string, left int) string {
	var head [2]byte
	binary.BigEndian.PutUint16(head[:], uint16(left))
	raw := append(head[:], target...)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(e.mac(payload))
}

// Resume reads a maze state. ok is false if it was tampered with.
func (e *Env) Resume(state string) (target string, left int, ok bool) {
	payload, sig, found := strings.Cut(state, ".")
	if !found {
		return "", 0, false
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(want, e.mac(payload)) {
		return "", 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(raw) < 2 {
		return "", 0, false
	}
	return string(raw[2:]), int(binary.BigEndian.Uint16(raw[:2])), true
}

func (e *Env) redirect(w http.ResponseWriter, j Job) Result {
	target := j.Path
	if j.Query != "" {
		target += "?" + j.Query
	}
	hops := 5 + e.World.Rand("maze", j.Visitor.ID, j.Path).IntN(8)
	return e.hop(w, target, hops)
}

// NextHop builds the page for one maze step: another redirect, or the target
// itself once no hops are left. The server renders the latter normally.
func (e *Env) NextHop(target string, left int) world.Page {
	if left <= 0 {
		return world.Page{Status: 0} // tells the server to serve target plainly
	}
	p := world.Page{Status: hopStatus(left), Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body: []byte("<html><body>Weiterleitung …</body></html>\n")}
	p.Header.Set("Location", MazePath+"?state="+e.sign(target, left-1))
	return p
}

func (e *Env) hop(w http.ResponseWriter, target string, left int) Result {
	n := writePage(w, e.NextHop(target, left))
	return Result{Trap: "redirect", Bytes: n, End: "complete"}
}

func hopStatus(left int) int {
	return []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusMovedPermanently, http.StatusPermanentRedirect}[left%4]
}

// --- 1xx -----------------------------------------------------------------

func (e *Env) informational(w http.ResponseWriter, r *http.Request, j Job) Result {
	rng := e.World.Rand("1xx", j.Visitor.ID, j.Path)
	count := 3 + rng.IntN(4)
	clue := "/"
	if len(j.Page.Clues) > 0 {
		clue = j.Page.Clues[rng.IntN(len(j.Page.Clues))]
	}
	for i := range count {
		if err := e.Sleep(r.Context(), time.Second+time.Duration(rng.Int64N(int64(time.Second)))); err != nil {
			return Result{Trap: "informational", End: "client_gone"}
		}
		code := []int{http.StatusProcessing, http.StatusEarlyHints}[i%2]
		if code == http.StatusEarlyHints {
			w.Header().Set("Link", "<"+clue+">; rel=preload")
		}
		w.WriteHeader(code)
		w.Header().Del("Link")
	}
	n := writePage(w, j.Page)
	return Result{Trap: "informational", Bytes: n, End: "complete"}
}

// --- filler --------------------------------------------------------------

func (e *Env) filler(w http.ResponseWriter, r *http.Request, j Job) Result {
	if j.Page.Kind == world.KindAPI {
		return e.fillerJSON(w, r, j)
	}
	ct := j.Page.Header.Get("Content-Type")
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(j.Page.Status)
	// Insert generated prose just before the closing tags, streamed in pieces.
	body := j.Page.Body
	cut := len(body)
	if i := strings.LastIndex(string(body), "</main>"); i >= 0 {
		cut = i
	}
	total, _ := w.Write(body[:cut])
	written := e.streamFiller(w, r, j, fillerTarget-cut)
	n, _ := w.Write(body[cut:])
	return Result{Trap: "filler", Bytes: int64(total + written + n), End: "complete"}
}

func (e *Env) streamFiller(w http.ResponseWriter, r *http.Request, j Job, size int) int {
	flusher, _ := w.(http.Flusher)
	written := 0
	for section := 0; written < size; section++ {
		if r.Context().Err() != nil {
			break
		}
		chunk := e.World.Filler(fmt.Sprintf("%s#%d", j.Path, section), 8000)
		n, err := w.Write([]byte("\n<!-- " + strconv.Itoa(section) + " -->\n"))
		m, err2 := w.Write(chunk)
		written += n + m
		if err != nil || err2 != nil {
			break
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	return written
}

func (e *Env) fillerJSON(w http.ResponseWriter, r *http.Request, j Job) Result {
	// Keep the real object's fields, then stream a long "audit_log" array so
	// nothing large is held in memory at once (one note per write).
	base := bytes.TrimRight(j.Page.Body, " \t\r\n")
	if len(base) == 0 || base[len(base)-1] != '}' {
		base = []byte("{}")
	}
	prefix := base[:len(base)-1]
	if len(prefix) > 1 { // non-empty object: add a comma before our field
		prefix = append(prefix, ',')
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(j.Page.Status)
	flusher, _ := w.(http.Flusher)
	total, _ := w.Write(append(prefix, []byte("\n\"audit_log\":[")...))
	written := 0
	for i := 0; written < fillerTarget; i++ {
		if r.Context().Err() != nil {
			break
		}
		note, _ := json.Marshal(string(e.World.Filler(fmt.Sprintf("%s#%d", j.Path, i), 1000)))
		sep := []byte("\n")
		if i > 0 {
			sep = []byte(",\n")
		}
		a, _ := w.Write(sep)
		b, err := w.Write(note)
		written += a + b
		if err != nil {
			break
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	n, _ := w.Write([]byte("]}\n"))
	return Result{Trap: "filler", Bytes: int64(total + written + n), End: "complete"}
}
