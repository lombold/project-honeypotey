package world

import (
	"net/netip"
	"slices"
	"testing"
)

const testSeed = "test-seed"

func TestDeterministic(t *testing.T) {
	draw := func(seed string, parts ...string) [4]uint64 {
		r := New(seed, "").Rand(parts...)
		return [4]uint64{r.Uint64(), r.Uint64(), r.Uint64(), r.Uint64()}
	}
	base := draw("a", "x", "y")
	if draw("a", "x", "y") != base {
		t.Error("same seed and parts gave different numbers")
	}
	if draw("b", "x", "y") == base {
		t.Error("another seed gave the same numbers")
	}
	if draw("a", "xy") == base || draw("a", "x", "y", "") == base {
		t.Error("differently split parts gave the same numbers")
	}
}

func TestVisitorIDStable(t *testing.T) {
	p := netip.MustParsePrefix("192.0.2.1/32")
	a, b := New(testSeed, "").VisitorID(p), New(testSeed, "").VisitorID(p)
	if a != b || len(a) != 16 {
		t.Errorf("ids %q and %q, want equal and 16 characters", a, b)
	}
	if New(testSeed, "").VisitorID(netip.MustParsePrefix("192.0.2.2/32")) == a {
		t.Error("two addresses share an id")
	}
}

func TestCompanyOverride(t *testing.T) {
	if got := New(testSeed, "Muster & Söhne AG").Company; got != "Muster & Söhne AG" {
		t.Errorf("Company = %q, want the configured name", got)
	}
	if got := New(testSeed, "Muster & Söhne AG").slug; got != "muster-soehne" {
		t.Errorf("slug = %q, want muster-soehne", got)
	}
	if got := New(testSeed, "").Company; !slices.Contains(companyNames, got) {
		t.Errorf("Company = %q, want one of the built-in names", got)
	}
	if got := New(testSeed, "日本").slug; got != "corp" {
		t.Errorf("slug without Latin letters = %q, want corp", got)
	}
}
