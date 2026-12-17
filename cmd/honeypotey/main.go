// Command honeypotey runs the honeypot server.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/lombold/project-honeypotey/internal/config"
	"github.com/lombold/project-honeypotey/internal/server"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(os.Args[2:]))
	}
	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "honeypotey:", err)
		os.Exit(2)
	}
	debug.SetMemoryLimit(cfg.MemoryLimit)

	if cfg.SeedGenerated {
		fmt.Fprintln(os.Stderr, "honeypotey: no seed set; generated a random one. Fake content and credentials will change if the process restarts. Set HONEYPOTEY_SEED to keep them stable.")
	}
	srv, err := server.New(cfg, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "honeypotey:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "honeypotey: listening on %s (admin on %s)\n", cfg.Addr, cfg.AdminAddr)
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "honeypotey:", err)
		os.Exit(1)
	}
}

// healthcheck asks the admin endpoint whether the server is up, for containers.
func healthcheck(args []string) int {
	addr := "127.0.0.1:9090"
	if len(args) > 0 {
		addr = args[0]
	} else if a := os.Getenv("HONEYPOTEY_ADMIN_ADDR"); a != "" {
		addr = a
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + healthHost(addr) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

func healthHost(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
