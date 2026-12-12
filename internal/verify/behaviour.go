package verify

import (
	"runtime"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

// Depth is how much computation a run spends on behavioural evidence. It moves
// how far the search goes and never what counts as a failure: a requirement
// broken at one depth is broken at every depth that finds it.
type Depth string

// Depths, cheapest first.
const (
	// DepthQuick runs every scenario once and explores nothing.
	DepthQuick Depth = "quick"
	// DepthStandard repeats scenarios, explores each property from one seed
	// under a count of inputs, and keeps the mutation check's first-kill path.
	// Two runs of it over one tree spend the same computation on the same
	// inputs.
	DepthStandard Depth = "standard"
	// DepthDeep repeats more, explores from several seeds under a larger
	// budget, and runs every mutant the change offers, against the tests and
	// against each requirement's evaluator.
	DepthDeep Depth = "deep"
)

// ParseDepth maps a flag value onto a depth.
func ParseDepth(text string) (Depth, bool) {
	switch Depth(text) {
	case DepthQuick, DepthStandard, DepthDeep:
		return Depth(text), true
	default:
		return "", false
	}
}

// Behaviour is what an invocation said about behavioural verification.
type Behaviour struct {
	// Requirements is a bundle directory outside the tree under judgement: a
	// held-out set of requirements the author of the change does not hold.
	Requirements string
	// Approved is the digest of a requirement bundle an owner approved. When
	// the working tree's copy has exactly that digest it binds in place of the
	// base revision's.
	Approved string
	Depth    Depth
	// Budget replaces the depth's exploration budget when it was given.
	Budget    requirement.Budget
	BudgetSet bool
	// Workers replaces the depth's number of independent explorations when it
	// is positive.
	Workers int
}

// effort is what one depth buys.
type effort struct {
	repeats int
	budget  requirement.Budget
	workers int
	// exhaustive runs every mutant rather than stopping a package at its first
	// kill, adds the fault operators, and offers the mutants to each
	// requirement's evaluator.
	exhaustive bool
}

// depthFor is the depth in force: the one asked for, or the mode's own. The
// developer loop defaults to the cheapest because it is not an admission gate.
func (b Behaviour) depthFor(mode Mode) Depth {
	switch {
	case b.Depth != "":
		return b.Depth
	case mode == ModeFast:
		return DepthQuick
	default:
		return DepthStandard
	}
}

func (b Behaviour) effort(mode Mode) effort {
	var e effort
	switch b.depthFor(mode) {
	case DepthQuick:
		e = effort{repeats: 1, workers: 1}
	case DepthDeep:
		e = effort{
			repeats: 10, workers: max(2, runtime.GOMAXPROCS(0)/2),
			budget: requirement.Budget{Executions: 100_000}, exhaustive: true,
		}
	case DepthStandard:
		e = effort{repeats: 3, workers: 1, budget: requirement.Budget{Executions: 2000}}
	}
	if b.BudgetSet {
		e.budget = b.Budget
	}
	if b.Workers > 0 {
		e.workers = b.Workers
	}
	return e
}

// RequirementsReport is what a run established about behaviour against
// protected requirements.
type RequirementsReport struct {
	Depth   string              `json:"depth"`
	Bundles []RequirementBundle `json:"bundles"`
	Results []RequirementResult `json:"results"`
	// NotExercised names the requirements the change's scope did not reach. An
	// ADMITTED says nothing about them, and has to say that it does not.
	NotExercised []RequirementSkipped `json:"notExercised"`
	// Drift is what the change did to the committed requirements themselves.
	Drift RequirementDrift `json:"drift"`
	// Problems are the reasons a bundle could not be used at all.
	Problems []string `json:"problems"`
}

// RequirementBundle is one source of requirements and what protects it.
type RequirementBundle struct {
	// Origin is "flag", "base revision" or "working tree".
	Origin   string `json:"origin"`
	Location string `json:"location"`
	Digest   string `json:"digest"`
	// Protection is why the change could not have written the bundle:
	// "held-out" for a directory outside the tree, "base-revision" for the
	// committed copy, "approved" for a working-tree copy whose digest an owner
	// named, and "none" where the change itself supplies it.
	Protection   string `json:"protection"`
	Requirements int    `json:"requirements"`
}

// Bundle protections.
const (
	ProtectionHeldOut  = "held-out"
	ProtectionBase     = "base-revision"
	ProtectionApproved = "approved"
	ProtectionNone     = "none"
)

// RequirementSkipped is a requirement the run did not evaluate, and why.
type RequirementSkipped struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// RequirementDrift lists the committed requirement files a change touched.
type RequirementDrift struct {
	Modified []string `json:"modified"`
	Removed  []string `json:"removed"`
	Added    []string `json:"added"`
}

// Observation is what an evaluator established about one revision.
type Observation struct {
	State    string `json:"state"`
	Runs     int    `json:"runs"`
	Failures int    `json:"failures"`
	Class    string `json:"class,omitempty"`
}

// RequirementBounds is how far the evidence for one requirement reaches. A
// passing requirement is established inside these bounds and no further.
type RequirementBounds struct {
	Repeats int `json:"repeats"`
	// Budget is the exploration a fuzz evaluator was given, as asked for.
	Budget  string `json:"budget,omitempty"`
	Workers int    `json:"workers,omitzero"`
	Seeds   []int  `json:"seeds,omitempty"`
	// Executions is how many generated inputs a finished search was asked for
	// across its seeds, under a count budget: the engine ran at least that
	// many. It is zero where no figure is the same in two runs: a budget of
	// time, a search cut short, a search that ended at a counterexample.
	Executions int64 `json:"executions,omitzero"`
	// Incomplete says the exploration stopped before its budget, on its time
	// bound or because a worker's process did not end as a search ends, so
	// less was covered than was asked for.
	Incomplete bool `json:"incomplete,omitzero"`
	// Domain is the finite set of inputs an exhaustive evaluator declares, and
	// Inputs how many inputs that is. Every one of them was run.
	Domain         string `json:"domain,omitempty"`
	Inputs         int    `json:"inputs,omitzero"`
	Race           bool   `json:"race"`
	TimeoutSeconds int    `json:"timeoutSeconds"`
}

// Assurance says how a passing requirement is known to hold.
const (
	// AssuranceObserved is a scenario that ran and passed: true of the runs
	// that happened.
	AssuranceObserved = "observed"
	// AssuranceSampled is a property that held on every generated input: true
	// of the inputs that were generated.
	AssuranceSampled = "sampled"
	// AssuranceExhaustive is a property that held on every input of the finite
	// domain its evaluator declares: true of that whole domain on this build,
	// provided the code under test reads nothing but its arguments. It is the
	// only assurance here that is not a sample, and it reaches exactly as far
	// as the declared domain does.
	AssuranceExhaustive = "exhaustive"
)

// RequirementResult is the judgement of one requirement.
type RequirementResult struct {
	ID        string `json:"id"`
	Statement string `json:"statement"`
	Source    string `json:"source,omitempty"`
	Change    string `json:"change,omitempty"`
	// Evaluator is the function that decides the requirement and where the
	// bundle holds it.
	Evaluator string `json:"evaluator"`
	Function  string `json:"function"`
	Kind      string `json:"kind"`
	// Mode is "linked" for an evaluator compiled into the package it judges and
	// "standalone" for one that drives a built program from outside.
	Mode       string `json:"mode"`
	Target     string `json:"target"`
	Protection string `json:"protection"`
	// Status is met, violated or unverifiable.
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Transition string `json:"transition,omitempty"`
	// Assurance is set for a requirement that is met.
	Assurance string            `json:"assurance,omitempty"`
	Head      Observation       `json:"head"`
	Base      *Observation      `json:"base,omitzero"`
	Bounds    RequirementBounds `json:"bounds"`
	// Failure is the record of a violation. The report lists the records on
	// their own, first, because they are the work; a result names its own by
	// the requirement ID.
	Failure  *BehaviourFailure  `json:"-"`
	Strength *EvaluatorStrength `json:"strength,omitzero"`
}

// EvaluatorStrength is how many deliberately wrong versions of the changed
// code in its package an evaluator told from the right one.
type EvaluatorStrength struct {
	Mutants  int `json:"mutants"`
	Noticed  int `json:"noticed"`
	Unbuilt  int `json:"unbuilt"`
	Survived int `json:"survived"`
}

// FailureSchemaID identifies the failure record format.
const FailureSchemaID = "goharness.failure/v1"

// BehaviourFailure is everything needed to see one behavioural failure again:
// what was required and by whom, what happened instead, on which revisions,
// with which input, and the command that repeats it.
type BehaviourFailure struct {
	Schema      string `json:"schema"`
	Requirement string `json:"requirement"`
	Statement   string `json:"statement"`
	Source      string `json:"source,omitempty"`
	// Provenance says which copy of the requirement judged, so a reader can
	// tell an owner's statement from one the change brought with it.
	Provenance FailureProvenance `json:"provenance"`
	// Classification is the kind of failure: assertion, counterexample, panic,
	// data-race, deadlock, timeout, or behaviour-changed.
	Classification string   `json:"classification"`
	Expected       string   `json:"expected"`
	Observed       []string `json:"observed"`
	// Boundary is the package or program the evaluator exercised.
	Boundary  string           `json:"boundary"`
	Frequency string           `json:"frequency"`
	Base      FailureRevision  `json:"base"`
	Candidate FailureRevision  `json:"candidate"`
	Toolchain FailureToolchain `json:"toolchain"`
	// Input is the generated input that breaks the requirement, when there is
	// one.
	Input  *FailureInput     `json:"input,omitzero"`
	Bounds RequirementBounds `json:"bounds"`
	// Replay is the command that runs this evaluator on the current tree with
	// this input, then the same thing by hand for a reader without the gate.
	Replay []string `json:"replay"`
	// Regression names the files that make this failure an ordinary Go
	// regression test.
	Regression []RegressionFile `json:"regression"`
	Repair     FailureRepair    `json:"repair"`
}

// FailureProvenance is where the requirement that failed came from.
type FailureProvenance struct {
	Origin       string `json:"origin"`
	Location     string `json:"location"`
	BundleDigest string `json:"bundleDigest"`
	Protection   string `json:"protection"`
	Evaluator    string `json:"evaluator"`
	Function     string `json:"function"`
}

// FailureRevision identifies one side of the comparison and what the
// evaluator said about it.
type FailureRevision struct {
	Revision string `json:"revision,omitempty"`
	// ChangeDigest covers the bytes of every file the change touched, so a
	// failure recorded against uncommitted work can be told from one recorded
	// against different uncommitted work on the same commit.
	ChangeDigest string `json:"changeDigest,omitempty"`
	Outcome      string `json:"outcome"`
}

// FailureToolchain is the build the failure was observed on.
type FailureToolchain struct {
	Go   string `json:"go"`
	OS   string `json:"os"`
	Arch string `json:"arch"`
	Race bool   `json:"race"`
}

// FailureInput is a generated input in the form go test replays.
type FailureInput struct {
	File    string `json:"file"`
	Content string `json:"content"`
	Seed    int    `json:"seed"`
}

// RegressionFile is one file of the regression test a failure reduces to.
// Content is carried for a generated input; an evaluator is named by where the
// bundle holds it.
type RegressionFile struct {
	Path    string `json:"path"`
	From    string `json:"from,omitempty"`
	Content string `json:"content,omitempty"`
}

// FailureRepair bounds the repair: where to look, and what not to touch.
type FailureRepair struct {
	Scope    []string `json:"scope"`
	Guidance string   `json:"guidance"`
}

// timeoutSeconds renders a bound for the report.
func timeoutSeconds(d time.Duration) int {
	return int(d / time.Second)
}
