// Package verify owns the verification pipeline: scope resolution, the runnable
// execution DAG behind the admission plan, the bounded concurrent scheduler,
// and the assembly of quality claims into an admission decision.
package verify

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/flow"
)

// Mode selects scope and depth. Modes never change the quality threshold.
type Mode string

// Verification modes.
const (
	ModeFast   Mode = "fast"
	ModeVerify Mode = "verify"
	ModeAudit  Mode = "audit"
)

// ParseMode maps a command name onto a mode.
func ParseMode(command string) (Mode, bool) {
	switch command {
	case "fast":
		return ModeFast, true
	case "verify":
		return ModeVerify, true
	case "audit":
		return ModeAudit, true
	default:
		return "", false
	}
}

// IsAdmissionGate reports whether a mode may declare a change complete. fast is
// a developer loop aid and never is one.
func (m Mode) IsAdmissionGate() bool {
	return m == ModeVerify || m == ModeAudit
}

// checkResult is what one check returns to the coordinator: evidence it
// produced, plus any obligation it could not discharge despite running.
type checkResult struct {
	evidence     []evidence.Evidence
	unproducible []admission.Unproducible
	mutation     *MutationCoverage
	requirements *RequirementsReport
	expectations *ExpectationsReport
	flow         *flow.Stats
}

// MutationCoverage is what the mutation check measured, so a discharged
// obligation says how much of the change it looked at rather than only that
// nothing was found wanting.
//
// The counts add up: Candidates is everything the operators could produce,
// Mutants the part selected under the cap, and each selected mutant is exactly
// one of run (killed or survived), not built, timed out, or not run. Whether a
// survivor is equivalent to the original, and so could never be killed, is not
// decided here and no count claims it.
type MutationCoverage struct {
	// Targets counts the changed functions offered to the mutation operators,
	// and UnmutatedTargets the ones in which no operator found anything to
	// change.
	Targets          int `json:"targets"`
	UnmutatedTargets int `json:"unmutatedTargets"`
	// Candidates counts every mutant the operators produced, and Mutants the
	// ones selected under the cap.
	Candidates int `json:"candidates"`
	Mutants    int `json:"mutants"`
	// Packages counts the changed packages a mutant was generated in, and
	// PackagesNoticed the ones where a test failed on one.
	Packages        int `json:"packages"`
	PackagesNoticed int `json:"packagesNoticed"`
	Ran             int `json:"ran"`
	Killed          int `json:"killed"`
	// Survived counts the mutants no test noticed. On the first-kill path that
	// is only the ones in a package where no test noticed any; an exhaustive
	// run counts every one.
	Survived int `json:"survived"`
	Unbuilt  int `json:"unbuilt"`
	TimedOut int `json:"timedOut"`
	// NotRun counts the selected mutants that were never offered to a test:
	// their package was settled by an earlier kill, or the budget ended.
	NotRun int `json:"notRun"`
	// Exhaustive says every selected mutant was offered to the tests. Without
	// it one kill settles a package, and Killed says that a defect can be
	// noticed there, not how many would be.
	Exhaustive bool `json:"exhaustive"`
	// Required says a search in which no test noticed anything fails the claim,
	// which is the case where the change edits tests. Otherwise the check is a
	// probe of a change that came with no test, and what it finds is advice.
	Required bool `json:"required"`
}

type runFunc func(ctx context.Context) (checkResult, error)

// Check is one node of the runnable execution DAG.
type Check struct {
	ID        string
	Tool      string
	DependsOn []string
	Produces  []admission.EvidenceKind
	run       runFunc
}

// ExecutionPlan is the deterministic runnable DAG for one phase of a run.
type ExecutionPlan struct {
	Mode     Mode
	Checks   []Check
	Packages []string
	Files    []string
	Tests    []string
	// LocalScope names the package directories the directory-local checks
	// examined, and is nil where they examined every directory in Packages. A
	// run that looked at less than its scope has to say so, or an ADMITTED
	// cannot be audited by the person who stands behind it.
	LocalScope []string
	// Unplaced names the changed files that are no package's input: nothing
	// builds from them, no package sits at or above them and no source names
	// them, so they chose no test. A reader who knows a test reads one of them has to be able to see
	// that the run did not.
	Unplaced []string
}

// CheckIDs lists the planned check IDs in execution order.
func (p ExecutionPlan) CheckIDs() []string {
	out := make([]string, 0, len(p.Checks))
	for _, c := range p.Checks {
		out = append(out, c.ID)
	}
	return out
}

// Tools lists the distinct tools the plan will invoke, sorted.
func (p ExecutionPlan) Tools() []string {
	var out []string
	for _, c := range p.Checks {
		if c.Tool != "" && !slices.Contains(out, c.Tool) {
			out = append(out, c.Tool)
		}
	}
	slices.Sort(out)
	return out
}

// ProgressEvent reports a check starting or finishing, so a terminal front end
// can show transient progress without the engine knowing anything about
// terminals.
type ProgressEvent struct {
	Phase   string
	Check   string
	Total   int
	Done    bool
	Elapsed time.Duration
}

// CheckFailure records a tool, environment, or infrastructure failure. It is
// never evidence of a code defect: it makes the claims it was meant to support
// INCONCLUSIVE.
type CheckFailure struct {
	CheckID string `json:"checkId"`
	Tool    string `json:"tool"`
	Reason  string `json:"reason"`
	Hint    string `json:"hint,omitempty"`
}

func sortChecks(checks []Check) {
	slices.SortFunc(checks, func(a, b Check) int { return strings.Compare(a.ID, b.ID) })
}

// scopeFor returns the reverse-dependency scope a mode applies to compilation
// and lint, and the narrower scope it applies to tests.
func scopeFor(mode Mode) (lint, tests change.Scope) {
	if mode == ModeFast {
		return change.ScopeDirectDependents, change.ScopeChangedOnly
	}
	return change.ScopeFullClosure, change.ScopeFullClosure
}
