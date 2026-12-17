// Package config reads settings from flags and HONEYPOTEY_* variables.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// TrapNames lists the traps that can be switched off.
var TrapNames = []string{"timing", "flaky", "error", "redirect", "informational", "filler", "drip", "endless", "bomb"}

type Config struct {
	Addr, TLSAddr, TLSCert, TLSKey, AdminAddr string

	Seed          string
	SeedGenerated bool
	CompanyName   string

	MaxConns, MaxConnsPerIP, MaxHeld, MaxVisitors int
	BandwidthBits                                 int64
	MaxResponseTime                               time.Duration
	MaxResponseBytes, MaxRequestBody, MemoryLimit int64
	StageTTL, VisitIdle                           time.Duration

	TrustedProxies, IgnoreIPs []netip.Prefix
	DisabledTraps             map[string]bool
	WebhookURL                string
}

// Load applies defaults, then environment variables, then flags.
func Load(args []string, getenv func(string) string) (Config, error) {
	c := Config{DisabledTraps: map[string]bool{}}
	fs := flag.NewFlagSet("honeypotey", flag.ContinueOnError)

	fs.StringVar(&c.Addr, "addr", ":8080", "HTTP listen address")
	fs.StringVar(&c.TLSAddr, "tls-addr", "", "HTTPS listen address, for example :8443 (off when empty)")
	fs.StringVar(&c.TLSCert, "tls-cert", "", "certificate file (self-signed when empty)")
	fs.StringVar(&c.TLSKey, "tls-key", "", "certificate key file")
	fs.StringVar(&c.AdminAddr, "admin-addr", "127.0.0.1:9090", "health and metrics listen address")
	fs.StringVar(&c.Seed, "seed", "", "secret that determines all fake content (random when empty)")
	fs.StringVar(&c.CompanyName, "company-name", "", "name of the fake company (chosen by the seed when empty)")
	fs.IntVar(&c.MaxConns, "max-conns", 2000, "open connections in total")
	fs.IntVar(&c.MaxConnsPerIP, "max-conns-per-ip", 100, "open connections per IP address")
	fs.IntVar(&c.MaxHeld, "max-held", 1000, "responses being held slow at once")
	fs.IntVar(&c.MaxVisitors, "max-visitors", 50000, "visitors remembered at once")
	fs.Int64Var(&c.BandwidthBits, "bandwidth-bits", 50_000_000, "outgoing bits per second")
	fs.DurationVar(&c.MaxResponseTime, "max-response-time", 10*time.Minute, "longest single response")
	fs.Int64Var(&c.MaxResponseBytes, "max-response-bytes", 100_000_000, "largest single response in bytes sent")
	fs.Int64Var(&c.MaxRequestBody, "max-request-body", 64<<10, "request body bytes read")
	fs.Int64Var(&c.MemoryLimit, "memory-limit", 256<<20, "memory target in bytes")
	fs.DurationVar(&c.StageTTL, "stage-ttl", 24*time.Hour, "inactivity after which a visitor's score is forgotten")
	fs.DurationVar(&c.VisitIdle, "visit-idle", 30*time.Minute, "inactivity after which a visit summary is logged")
	fs.StringVar(&c.WebhookURL, "webhook-url", "", "URL that receives alerts (off when empty)")
	fs.Func("trusted-proxies", "comma-separated proxy addresses whose X-Forwarded-For is trusted", prefixes(&c.TrustedProxies))
	fs.Func("ignore-ips", "comma-separated addresses that are logged but never trapped or alerted on", prefixes(&c.IgnoreIPs))
	fs.Func("disable-traps", "comma-separated traps to switch off: "+strings.Join(TrapNames, ", "), func(s string) error {
		clear(c.DisabledTraps)
		for _, name := range fields(s) {
			if !slices.Contains(TrapNames, name) {
				return fmt.Errorf("unknown trap %q", name)
			}
			c.DisabledTraps[name] = true
		}
		return nil
	})

	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		key := "HONEYPOTEY_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v := getenv(key); v != "" && envErr == nil {
			if err := fs.Set(f.Name, v); err != nil {
				envErr = fmt.Errorf("%s (%s): %w", f.Name, key, err)
			}
		}
	})
	if envErr != nil {
		return c, envErr
	}
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() > 0 {
		return c, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := c.validate(); err != nil {
		return c, err
	}

	if c.Seed == "" {
		b := make([]byte, 16)
		rand.Read(b)
		c.Seed, c.SeedGenerated = hex.EncodeToString(b), true
	}
	return c, nil
}

func (c *Config) validate() error {
	if c.MaxHeld < 0 {
		return fmt.Errorf("max-held must not be negative")
	}
	for name, v := range map[string]int64{
		"max-conns": int64(c.MaxConns), "max-conns-per-ip": int64(c.MaxConnsPerIP), "max-visitors": int64(c.MaxVisitors),
		"bandwidth-bits": c.BandwidthBits, "max-response-time": int64(c.MaxResponseTime), "max-response-bytes": c.MaxResponseBytes,
		"max-request-body": c.MaxRequestBody, "memory-limit": c.MemoryLimit, "stage-ttl": int64(c.StageTTL), "visit-idle": int64(c.VisitIdle),
	} {
		if v <= 0 {
			return fmt.Errorf("%s must be greater than zero", name)
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("tls-cert and tls-key must be set together")
	}
	if c.WebhookURL != "" {
		u, err := url.Parse(c.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("webhook-url must be an http or https URL")
		}
	}
	return nil
}

func prefixes(dst *[]netip.Prefix) func(string) error {
	return func(s string) error {
		var out []netip.Prefix
		for _, f := range fields(s) {
			if a, err := netip.ParseAddr(f); err == nil {
				out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
				continue
			}
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return fmt.Errorf("%q is not an IP address or range", f)
			}
			out = append(out, p.Masked())
		}
		*dst = out
		return nil
	}
}

func fields(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
