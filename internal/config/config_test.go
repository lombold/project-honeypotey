package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func env(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Load(nil, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SeedGenerated || len(c.Seed) != 32 || strings.Trim(c.Seed, "0123456789abcdef") != "" {
		t.Errorf("seed %q generated=%v, want 32 generated hex characters", c.Seed, c.SeedGenerated)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"Addr", c.Addr, ":8080"},
		{"TLSAddr", c.TLSAddr, ""},
		{"AdminAddr", c.AdminAddr, "127.0.0.1:9090"},
		{"MaxConns", c.MaxConns, 2000},
		{"MaxConnsPerIP", c.MaxConnsPerIP, 100},
		{"MaxHeld", c.MaxHeld, 1000},
		{"MaxVisitors", c.MaxVisitors, 50000},
		{"BandwidthBits", c.BandwidthBits, int64(50_000_000)},
		{"MaxResponseTime", c.MaxResponseTime, 10 * time.Minute},
		{"MaxResponseBytes", c.MaxResponseBytes, int64(100_000_000)},
		{"MaxRequestBody", c.MaxRequestBody, int64(64 << 10)},
		{"MemoryLimit", c.MemoryLimit, int64(256 << 20)},
		{"StageTTL", c.StageTTL, 24 * time.Hour},
		{"VisitIdle", c.VisitIdle, 30 * time.Minute},
	}
	for _, k := range checks {
		if k.got != k.want {
			t.Errorf("%s = %v, want %v", k.name, k.got, k.want)
		}
	}
}

func TestGeneratedSeedsDiffer(t *testing.T) {
	a, _ := Load(nil, env(nil))
	b, _ := Load(nil, env(nil))
	if a.Seed == b.Seed {
		t.Error("two starts generated the same seed")
	}
}

func TestFlagBeatsEnv(t *testing.T) {
	e := env(map[string]string{"HONEYPOTEY_MAX_CONNS": "5", "HONEYPOTEY_SEED": "s3"})
	c, err := Load(nil, e)
	if err != nil || c.MaxConns != 5 || c.Seed != "s3" || c.SeedGenerated {
		t.Errorf("env only: conns=%d seed=%q generated=%v err=%v", c.MaxConns, c.Seed, c.SeedGenerated, err)
	}
	c, err = Load([]string{"--max-conns=7"}, e)
	if err != nil || c.MaxConns != 7 {
		t.Errorf("flag: conns=%d err=%v, want 7", c.MaxConns, err)
	}
}

func TestPrefixes(t *testing.T) {
	c, err := Load(nil, env(map[string]string{"HONEYPOTEY_TRUSTED_PROXIES": "192.0.2.1, 2001:db8::/32"}))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::/32")}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[0] != want[0] || c.TrustedProxies[1] != want[1] {
		t.Errorf("got %v, want %v", c.TrustedProxies, want)
	}
}

func TestDisabledTraps(t *testing.T) {
	c, err := Load([]string{"--disable-traps=bomb, drip"}, env(nil))
	if err != nil || !c.DisabledTraps["bomb"] || !c.DisabledTraps["drip"] || len(c.DisabledTraps) != 2 {
		t.Errorf("got %v, %v", c.DisabledTraps, err)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"HONEYPOTEY_DISABLE_TRAPS":   "bomb,laser",
		"HONEYPOTEY_WEBHOOK_URL":     "ftp://hooks.example/x",
		"HONEYPOTEY_MAX_HELD":        "-1",
		"HONEYPOTEY_BANDWIDTH_BITS":  "0",
		"HONEYPOTEY_TLS_CERT":        "/cert.pem",
		"HONEYPOTEY_MAX_CONNS":       "many",
		"HONEYPOTEY_TRUSTED_PROXIES": "not-an-ip",
	}
	for name, value := range cases {
		_, err := Load(nil, env(map[string]string{name: value}))
		setting := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(name, "HONEYPOTEY_"), "_", "-"))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s=%s: error %v should name %q", name, value, err, setting)
		}
	}
}
