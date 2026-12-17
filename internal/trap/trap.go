// Package trap decides how a page is delivered, to waste an attacker's time.
package trap

import (
	"context"
	"net/http"
	"time"

	"github.com/lombold/project-honeypotey/internal/limits"
	"github.com/lombold/project-honeypotey/internal/visitor"
	"github.com/lombold/project-honeypotey/internal/world"
)

// Env holds what every trap needs.
type Env struct {
	World    *world.World
	Slots    *limits.Slots
	Sleep    func(context.Context, time.Duration) error
	MaxTime  time.Duration
	MaxBytes int64
	Disabled map[string]bool

	// StallTimeout drops a client that stops reading mid-response (default 30s).
	StallTimeout time.Duration
	// now and deadline are injected in tests; nil means the real clock.
	now      func() time.Time
	deadline func(http.ResponseWriter, time.Time) error
}

func (e *Env) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// Job is one page to deliver.
type Job struct {
	Page    world.Page
	Visitor visitor.Snapshot
	Path    string
	Query   string
	Attempt int
}

// Result records what a delivery did, for the log and the visitor score.
type Result struct {
	Trap  string
	Bytes int64
	Held  time.Duration
	End   string // complete, client_gone, time_limit, byte_limit
}

// Names lists every trap, cheapest first.
func Names() []string {
	return []string{"timing", "flaky", "error", "redirect", "informational", "filler", "drip", "endless", "bomb"}
}

// minStage is the lowest stage at which a trap may be used.
var minStage = map[string]visitor.Stage{
	"timing": visitor.Unknown, "flaky": visitor.Suspicious, "error": visitor.Suspicious,
	"redirect": visitor.Suspicious, "informational": visitor.Suspicious, "filler": visitor.Suspicious,
	"drip": visitor.Attacker, "endless": visitor.Attacker, "bomb": visitor.Attacker,
}

// plainShare is the fraction of trappable pages delivered without a heavy trap.
var plainShare = map[visitor.Stage]float64{visitor.Suspicious: 0.5, visitor.Attacker: 0.35}

func (e *Env) on(name string) bool { return !e.Disabled[name] }

// fits reports whether a trap suits a page, before stage is considered.
func (e *Env) fits(name string, j Job, r *http.Request) bool {
	k := j.Page.Kind
	found := k != world.KindNormal && k != world.KindNotFound && j.Page.Status == 200
	switch name {
	case "timing":
		return true
	case "flaky", "error":
		return found && (name != "error" || k != world.KindLogin)
	case "redirect":
		return found && (k == world.KindListing || k == world.KindDocument)
	case "informational":
		return found && r.ProtoMajor == 1 && r.ProtoMinor == 1
	case "filler":
		return found && (k == world.KindDocument || k == world.KindAPI)
	case "drip":
		return found && (k == world.KindSecret || k == world.KindDownload)
	case "endless":
		return found && k == world.KindDownload && isStream(j.Path)
	case "bomb":
		return found && k == world.KindDownload
	}
	return false
}

// Choose picks the trap for a request. The choice is fixed per visitor and path.
func (e *Env) Choose(r *http.Request, j Job) string {
	if r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "none"
	}
	stage := j.Visitor.Stage
	if e.on("timing") && e.fits("timing", j, r) && (!canTrap(j) || stage == visitor.Unknown) {
		return "timing"
	}
	if !canTrap(j) || stage == visitor.Unknown {
		return "none"
	}
	var fitting []string
	for _, name := range Names() {
		if name != "timing" && e.on(name) && stage >= minStage[name] && e.fits(name, j, r) {
			fitting = append(fitting, name)
		}
	}
	if len(fitting) == 0 {
		return "timing"
	}
	rng := e.World.Rand("trap", j.Visitor.ID, j.Path)
	if rng.Float64() < plainShare[stage] {
		return "timing"
	}
	return fitting[rng.IntN(len(fitting))]
}

// canTrap reports whether a page may carry a heavy trap at all.
func canTrap(j Job) bool {
	k := j.Page.Kind
	return j.Page.Status == 200 && k != world.KindNormal && k != world.KindNotFound
}

func isStream(path string) bool {
	switch {
	case hasSuffix(path, ".log"), hasSuffix(path, ".csv"), hasSuffix(path, ".sql"):
		return true
	}
	return false
}

func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}
