//go:build e2e

// Package e2e builds the binary and drives it as a real child process.
package e2e

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type honeypot struct {
	URL, AdminURL string
	cmd           *exec.Cmd
}

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "honeypotey")
	out, err := exec.Command("go", "build", "-o", bin, "../../cmd/honeypotey").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func free(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func start(t *testing.T, extra ...string) *honeypot {
	t.Helper()
	// If HONEYPOTEY_TARGET is set, drive an already-running server (e.g. the
	// container) instead of building and starting our own.
	if target := os.Getenv("HONEYPOTEY_TARGET"); target != "" {
		admin := os.Getenv("HONEYPOTEY_TARGET_ADMIN")
		if admin == "" {
			admin = target
		}
		h := &honeypot{URL: strings.TrimRight(target, "/"), AdminURL: strings.TrimRight(admin, "/")}
		return h
	}
	bin := build(t)
	addr, admin := free(t), free(t)
	args := append([]string{"--addr=" + addr, "--admin-addr=" + admin, "--seed=e2e-seed"}, extra...)
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = os.NewFile(0, os.DevNull), os.Stderr
	if testing.Verbose() {
		cmd.Stdout = os.Stdout
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &honeypot{URL: "http://" + addr, AdminURL: "http://" + admin, cmd: cmd}
	t.Cleanup(func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() })
	waitReady(t, h.AdminURL+"/healthz")
	return h
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("server did not become ready")
}

func rss(t *testing.T, pid int) int64 {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return -1
	}
	kb, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb * 1024
}
