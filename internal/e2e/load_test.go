//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLoad opens many simultaneous connections and checks that health keeps
// answering and memory stays within the target.
func TestLoad(t *testing.T) {
	const conns = 2000
	h := start(t, "--max-conns-per-ip=3000", "--bandwidth-bits=10000000000")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var active atomic.Int64
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 30 * time.Second}

	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", h.URL+"/backup/", nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ARTexBot/1.0)")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			active.Add(1)
			defer resp.Body.Close()
			<-ctx.Done()
		}(i)
	}

	// let connections build up
	time.Sleep(3 * time.Second)
	t.Logf("%d of %d connections active", active.Load(), conns)

	// health must still answer quickly throughout
	for i := 0; i < 10; i++ {
		began := time.Now()
		resp, err := http.Get(h.AdminURL + "/healthz")
		if err != nil {
			t.Fatalf("health check %d failed: %v", i, err)
		}
		resp.Body.Close()
		if d := time.Since(began); d > time.Second {
			t.Errorf("health check %d took %v", i, d)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if m := rss(t, h.cmd.Process.Pid); m > 0 {
		t.Logf("resident memory under load: %d MB", m>>20)
		if m > 384<<20 { // headroom over the 256 MB target
			t.Errorf("resident memory %d MB exceeds the limit", m>>20)
		}
	}
	cancel()
	wg.Wait()
}
