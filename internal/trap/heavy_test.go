package trap

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lombold/project-honeypotey/internal/visitor"
	"github.com/lombold/project-honeypotey/internal/world"
)

func bombJob(path string) Job {
	return Job{
		Page:    world.Page{Status: 200, Kind: world.KindDownload, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: []byte("REAL HEAD\n")},
		Visitor: visitor.Snapshot{ID: "00112233445566ff", Stage: visitor.Attacker},
		Path:    path, Attempt: 1,
	}
}

func TestBombGzip(t *testing.T) {
	b := newBomb(64 << 20)
	var buf bytes.Buffer
	if err := b.WriteGzip(&buf, []byte("HEAD\n")); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, zr)
	if err != nil {
		t.Fatalf("after %d bytes: %v", n, err)
	}
	if n != 5+(64<<20) {
		t.Errorf("unpacked %d bytes, want %d", n, 5+(64<<20))
	}
}

func TestBombZip(t *testing.T) {
	b := newBomb(64 << 20)
	var buf bytes.Buffer
	if err := b.WriteZip(&buf, "export.sql", []byte("-- dump\n")); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != "export.sql" {
		t.Fatalf("zip has %d files", len(zr.File))
	}
	rc, err := zr.File[0].Open() // verifies the stored CRC32 while reading
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, rc)
	if err != nil {
		t.Fatalf("after %d bytes: %v", n, err)
	}
	if n != 8+(64<<20) {
		t.Errorf("unpacked %d bytes, want %d", n, 8+(64<<20))
	}
}

func TestBombFullSize(t *testing.T) {
	if testing.Short() {
		t.Skip("10 GB bomb")
	}
	const unpacked = 10 << 30
	b := newBomb(unpacked)
	counter := &countWriter{}
	if err := b.WriteGzip(counter, []byte("H")); err != nil {
		t.Fatal(err)
	}
	if counter.n > 12<<20 {
		t.Errorf("sent %d bytes on the wire, want at most 12 MB", counter.n)
	}
	zr, _ := gzip.NewReader(bytes.NewReader(counter.sample.Bytes()))
	io.Copy(io.Discard, io.LimitReader(zr, 1<<20)) // header and first block decode
}

type countWriter struct {
	n      int64
	sample bytes.Buffer
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.sample.Len() < 2<<20 {
		c.sample.Write(p)
	}
	c.n += int64(len(p))
	return len(p), nil
}

func TestBombNeedsGzip(t *testing.T) {
	e, _ := newEnv()
	e.only("bomb")
	j := bombJob("/backup/dump.sql")
	r := httptest.NewRequest("GET", j.Path, nil) // no Accept-Encoding
	rec := httptest.NewRecorder()
	res := e.serveAs(rec, r, j, "bomb")
	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Error("sent a gzip bomb without Accept-Encoding: gzip")
	}
	if res.Trap == "bomb" && !strings.HasSuffix(j.Path, ".zip") {
		t.Error("a non-zip page became a bomb without gzip support")
	}
}

func TestBombZipAlwaysAllowed(t *testing.T) {
	e, _ := newEnv()
	e.only("bomb")
	j := bombJob("/backup/dump.zip")
	rec := httptest.NewRecorder()
	res := e.serveAs(rec, httptest.NewRequest("GET", j.Path, nil), j, "bomb")
	if res.Trap != "bomb" {
		t.Fatalf("zip download got %q", res.Trap)
	}
	if _, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len())); err != nil {
		t.Fatalf("not a valid zip: %v", err)
	}
}

func TestDripGaps(t *testing.T) {
	e, w := newEnv()
	e.only("drip")
	rec := httptest.NewRecorder()
	res := e.serveAs(rec, request("GET"), dripJob(t, e), "drip")
	if res.Trap != "drip" {
		t.Fatalf("got %q", res.Trap)
	}
	for _, d := range w.all {
		if d > 3500*time.Millisecond {
			t.Errorf("drip gap of %v, want at most 3.5 s", d)
		}
	}
	if len(w.all) < 5 {
		t.Errorf("only %d drips", len(w.all))
	}
}

func dripJob(t *testing.T, e *Env) Job {
	t.Helper()
	j := Job{Page: world.Page{Status: 200, Kind: world.KindSecret, Header: http.Header{"Content-Type": {"text/plain"}}, Body: bytes.Repeat([]byte("secret\n"), 50)},
		Visitor: visitor.Snapshot{ID: "00112233445566ff", Stage: visitor.Attacker}, Path: "/.env", Attempt: 1}
	return j
}

func TestEndlessStopsAtByteLimit(t *testing.T) {
	e, _ := newEnv()
	e.only("endless")
	e.MaxBytes = 200_000
	rec := httptest.NewRecorder()
	res := e.serveAs(rec, request("GET"), bombJob("/backup/app.log"), "endless")
	if res.End != "byte_limit" || res.Bytes < 200_000 || res.Bytes > 500_000 {
		t.Errorf("endless result %+v", res)
	}
}

func TestDripStopsAtTimeLimit(t *testing.T) {
	e, _ := newEnv()
	e.only("drip")
	e.MaxTime = 10 * time.Millisecond
	taken := time.Duration(0)
	e.Sleep = func(ctx context.Context, d time.Duration) error { taken += d; return ctx.Err() }
	e.now = func() time.Time { return time.Unix(0, int64(taken)) }
	rec := httptest.NewRecorder()
	res := e.serveAs(rec, request("GET"), dripJob(t, e), "drip")
	if res.End != "time_limit" {
		t.Errorf("drip end = %q, want time_limit", res.End)
	}
}

func TestStalledReaderDropped(t *testing.T) {
	e, _ := newEnv()
	e.only("endless")
	e.StallTimeout = 200 * time.Millisecond
	j := bombJob("/backup/app.log")
	res := make(chan Result, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { res <- e.serveAs(w, r, j, "endless") }))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// never read the body
	select {
	case got := <-res:
		if got.End != "client_gone" {
			t.Errorf("stalled reader ended as %q, want client_gone", got.End)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("endless response did not stop for a stalled reader")
	}
}

func TestEndlessHasClues(t *testing.T) {
	e, _ := newEnv()
	e.only("endless")
	e.MaxBytes = 600_000
	rec := httptest.NewRecorder()
	e.serveAs(rec, request("GET"), bombJob("/backup/app.log"), "endless")
	if !strings.Contains(rec.Body.String(), "archive=/backup/") {
		t.Error("endless log carries no clue")
	}
}

func TestBombServeContent(t *testing.T) {
	e, _ := newEnv()
	e.only("bomb")
	for _, path := range []string{"/backup/a.zip", "/backup/b.gz"} {
		rec := httptest.NewRecorder()
		r := request("GET")
		res := e.serveAs(rec, r, bombJob(path), "bomb")
		if res.Trap != "bomb" || res.End != "complete" {
			t.Errorf("%s: %+v", path, res)
		}
		if rec.Body.Len() > 12<<20 {
			t.Errorf("%s: sent %d bytes", path, rec.Body.Len())
		}
	}
}

// countingFlushWriter records how many Write calls arrive, to prove streaming.
type countingFlushWriter struct {
	header  http.Header
	buf     strings.Builder
	writes  int
	flushes int
}

func (c *countingFlushWriter) Header() http.Header {
	if c.header == nil {
		c.header = http.Header{}
	}
	return c.header
}
func (c *countingFlushWriter) WriteHeader(int) {}
func (c *countingFlushWriter) Write(p []byte) (int, error) {
	c.writes++
	c.buf.Write(p)
	return len(p), nil
}
func (c *countingFlushWriter) Flush() { c.flushes++ }

func TestFillerJSONStreams(t *testing.T) {
	e, _ := newEnv()
	e.only("filler")
	j := trapped(t, e, "filler", visitor.Suspicious, world.KindAPI, "")
	cw := &countingFlushWriter{}
	e.serveAs(cw, request("GET"), j, "filler")
	if cw.writes < 10 || cw.flushes < 10 {
		t.Errorf("fillerJSON made %d writes / %d flushes, want many (streamed)", cw.writes, cw.flushes)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(cw.buf.String()), &v); err != nil {
		t.Fatalf("streamed JSON does not parse: %v", err)
	}
	if v["real"] != true {
		t.Error("streamed JSON lost the original fields")
	}
	if n := len(cw.buf.String()); n < 300_000 {
		t.Errorf("streamed JSON is only %d bytes", n)
	}
}
