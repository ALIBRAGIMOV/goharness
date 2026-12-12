// Package evaluate runs protected evaluators against a tree and reports what
// they observed.
//
// It is mechanism only. It builds an evaluator from a requirement bundle and
// one tree, runs it under a bounded budget, and says what happened: passed,
// failed, could not be built, found a counterexample. What that means for a
// change is decided elsewhere, by the code that knows which tree is the
// candidate and what the requirement expected of it.
//
// The evaluator's Go files come from the bundle and reach the build through an
// overlay, so no tree is ever written. The candidate's own test files in an
// evaluator's package are left out of that build: an evaluator is compiled with
// the code under judgement and with nothing else its author wrote for the test
// binary.
package evaluate

import (
	"context"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"runtime"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// State is what an evaluator established about one tree.
type State string

// Evaluator states.
const (
	// Passed means every run passed, and exploration, where there was any,
	// found nothing.
	Passed State = "passed"
	// Failed means every completed run failed, or exploration produced an
	// input the evaluator rejects.
	Failed State = "failed"
	// Intermittent means some runs passed and some failed on the same build.
	Intermittent State = "intermittent"
	// Skipped means the evaluator declined to judge.
	Skipped State = "skipped"
	// Absent means the build holds no function of that name.
	Absent State = "absent"
	// Unbuilt means the evaluator, or the program it drives, did not compile
	// against this tree.
	Unbuilt State = "unbuilt"
	// Unconfirmed means the process reported a pass that the test framework
	// did not confirm: the result line was on its output, and the line only
	// the framework's own exit writes was not. The code under judgement wrote
	// one and prevented the other.
	Unconfirmed State = "unconfirmed"
)

// Class says what kind of failure was observed, because the repair differs.
type Class string

// Failure classes.
const (
	ClassAssertion      Class = "assertion"
	ClassCounterexample Class = "counterexample"
	ClassPanic          Class = "panic"
	ClassDataRace       Class = "data-race"
	ClassDeadlock       Class = "deadlock"
	ClassTimeout        Class = "timeout"
)

// Subject is one tree an evaluator is pointed at.
type Subject struct {
	// Label names the tree in scratch paths and logs: head, base, mutant-03.
	Label string
	Root  string
	// Files is Root as a bounded file system. Package directories are listed
	// through it, so a path that escapes the tree is an error and never a file.
	Files fs.FS
	// Replace substitutes module files for this evaluation alone, keyed by
	// module-relative path. It is how a deliberately wrong implementation is
	// shown to an evaluator without the tree being written.
	Replace map[string]string
	// BaselineRoot is the tree whose build of a subject program is handed to a
	// standalone evaluator beside the one under evaluation. Empty when there
	// is no earlier revision to compare against.
	BaselineRoot string
}

// Input is one generated input kept from an earlier exploration, replayed
// before any new search.
type Input struct {
	Name    string
	Content string
}

// Effort is how much one evaluation may spend.
type Effort struct {
	// Repeats is how many times a scenario runs. One run of a scenario that
	// depends on scheduling samples one schedule.
	Repeats int
	// Budget is the exploration a fuzz evaluator gets when its requirement
	// names none of its own.
	Budget requirement.Budget
	// Workers is how many independent explorations a fuzz evaluator gets, each
	// from its own seed.
	Workers int
	// Timeout bounds one run of an evaluator that sets none.
	Timeout time.Duration
	Race    bool
	// Recorded holds inputs to replay first, by requirement ID.
	Recorded map[string][]Input
	// Explore, when set, says which evaluators may search at all. The rest
	// replay what is recorded and stop.
	Explore func(requirement.Requirement) bool
	// Shard restricts the search to one part of its jobs, so that several
	// machines can each take a part. The zero value takes them all.
	Shard Shard
}

// Shard names one part of a search split into Count parts, counting from one.
// The split is over the jobs of the search, each one requirement from one
// seed, in a fixed order, so every job belongs to exactly one shard and the
// shards together are the unsplit search.
type Shard struct {
	Index int
	Count int
}

// takes reports whether a shard holds the job at one position.
func (s Shard) takes(position int) bool {
	return s.Count <= 1 || position%s.Count == s.Index-1
}

// Exploration is what a fuzz evaluator's search covered.
type Exploration struct {
	Budget  string
	Workers int
	Seeds   []int
	// Executions is the number of generated inputs the engine ran. Under a
	// duration budget it differs from run to run.
	Executions int64
	// Incomplete says a worker stopped before its budget, on its time bound or
	// because its process ended some way other than the engine ending a
	// search, so the bound that was reached is smaller than the one asked for.
	Incomplete bool
}

// Counterexample is an input the evaluator rejects, as the fuzzing engine
// minimised and wrote it.
type Counterexample struct {
	// File is where go test looks for the input, relative to the evaluator's
	// package directory.
	File    string
	Content string
	Seed    int
}

// Outcome is what one evaluator established about one subject.
type Outcome struct {
	Requirement requirement.Requirement
	State       State
	Runs        int
	Failures    int
	Class       Class
	// Observed is what the evaluator said about its failure, a line each.
	Observed []string
	// Transcript is everything the evaluator logged, for comparing the same
	// evaluator on two trees.
	Transcript string
	// Detail says why there is no observation: the compiler's words, or what
	// was missing.
	Detail         string
	Counterexample *Counterexample
	Explored       *Exploration
	// Exhausted is the number of inputs of a declared domain the evaluator was
	// run on, which is all of them; zero for an evaluator that declares none.
	Exhausted int
	Race      bool
}

// Session builds and runs evaluators inside one scratch directory. It is used
// by one goroutine at a time: the parallelism is inside Evaluate.
type Session struct {
	Runner  tool.Runner
	Logger  *slog.Logger
	Scratch string
	// GoVersion is the toolchain evaluators are built with, as "go1.27.0". A
	// standalone evaluator's module declares it.
	GoVersion string
	// Limit bounds how many evaluator processes run at once; zero means half
	// the processors, because each of them is a test binary with goroutines of
	// its own and a scenario that depends on time should not be starved.
	Limit int

	programs map[string]program
}

func (s *Session) limit() int {
	if s.Limit > 0 {
		return s.Limit
	}
	return max(1, runtime.GOMAXPROCS(0)/2)
}

// unit is one requirement and the binary that decides it.
type unit struct {
	req    requirement.Requirement
	binary binary
}

// Evaluate builds the evaluators for the given requirements against one
// subject and runs them. Outcomes come back in the order of reqs.
//
// An error means the evaluation could not be carried out: scratch space, a
// process that would not start, a cancelled run. An evaluator that does not
// build or does not pass is an outcome.
func (s *Session) Evaluate(
	ctx context.Context, bundle requirement.Bundle, reqs []requirement.Requirement,
	subject Subject, effort Effort,
) ([]Outcome, error) {
	binaries := map[string]binary{}
	for _, pkg := range requirement.Packages(reqs) {
		built, err := s.build(ctx, bundle, pkg, subject, effort)
		if err != nil {
			return nil, err
		}
		binaries[pkg.Dir+"\x00"+pkg.Subject] = built
	}
	units := make([]unit, 0, len(reqs))
	for _, req := range reqs {
		units = append(units, unit{req: req, binary: binaries[req.Dir+"\x00"+req.Subject]})
	}

	outcomes := make([]Outcome, len(units))
	err := s.each(ctx, len(units), func(ctx context.Context, i int) error {
		outcome, err := s.scenario(ctx, bundle, subject, effort, units[i])
		outcomes[i] = outcome
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := s.explore(ctx, bundle, subject, effort, units, outcomes); err != nil {
		return nil, err
	}
	return outcomes, nil
}

// each runs fn for every index under the session's process limit. Every
// goroutine writes only its own slot and has returned by the time Wait does.
func (s *Session) each(ctx context.Context, n int, fn func(ctx context.Context, i int) error) error {
	group, gctx := errgroup.WithContext(ctx)
	group.SetLimit(s.limit())
	for i := range n {
		group.Go(func() error { return fn(gctx, i) })
	}
	return group.Wait()
}

// job is one worker's share of one evaluator's exploration.
type job struct {
	unit   int
	worker int
	budget requirement.Budget
}

// explore searches for inputs the fuzz evaluators reject, among the ones whose
// recorded inputs all passed.
//
// The jobs of every evaluator are flattened into one bounded pool and folded
// back in a fixed order, so which worker finished first never decides which
// counterexample is reported.
func (s *Session) explore(
	ctx context.Context, bundle requirement.Bundle, subject Subject, effort Effort,
	units []unit, outcomes []Outcome,
) error {
	var jobs []job
	position := 0
	for i, u := range units {
		budget := effort.Budget
		if !u.req.Budget.IsZero() {
			budget = u.req.Budget
		}
		if u.req.Kind != requirement.KindFuzz || outcomes[i].State != Passed || budget.IsZero() {
			continue
		}
		// A domain that was run in full leaves nothing for a search to sample.
		if u.req.Exhaustive() {
			continue
		}
		if effort.Explore != nil && !effort.Explore(u.req) {
			continue
		}
		workers := max(1, effort.Workers)
		outcomes[i].Explored = &Exploration{Budget: budget.String()}
		for w := range workers {
			position++
			if !effort.Shard.takes(position - 1) {
				continue
			}
			outcomes[i].Explored.Workers++
			jobs = append(jobs, job{unit: i, worker: w, budget: budget})
		}
	}
	found := make([]search, len(jobs))
	err := s.each(ctx, len(jobs), func(ctx context.Context, i int) error {
		result, err := s.search(ctx, bundle, subject, effort, units[jobs[i].unit], jobs[i])
		found[i] = result
		return err
	})
	if err != nil {
		return err
	}
	for i, j := range jobs {
		fold(&outcomes[j.unit], found[i])
	}
	return nil
}

// fold adds one worker's search to an evaluator's outcome. The first worker in
// order to hold a counterexample supplies it.
func fold(outcome *Outcome, result search) {
	explored := outcome.Explored
	explored.Seeds = append(explored.Seeds, result.seed)
	explored.Executions += result.executions
	explored.Incomplete = explored.Incomplete || result.incomplete
	if result.counterexample == nil || outcome.Counterexample != nil {
		return
	}
	outcome.State = Failed
	outcome.Failures++
	outcome.Class = result.class
	outcome.Observed = result.observed
	outcome.Counterexample = result.counterexample
}

// seedFor derives a worker's seed from the requirement it explores, so the
// same requirement explores the same inputs in every run and two requirements
// do not share a sequence.
func seedFor(id string, worker int) int {
	hash := fnv.New32a()
	// A hash never fails to accept bytes; the error is part of io.Writer.
	_, _ = hash.Write([]byte(id))
	return int(hash.Sum32()%1_000_000) + worker
}

// timeoutFor is the bound on one run of an evaluator.
func timeoutFor(req requirement.Requirement, effort Effort) time.Duration {
	if req.Timeout > 0 {
		return req.Timeout
	}
	if effort.Timeout > 0 {
		return effort.Timeout
	}
	return DefaultTimeout
}

// DefaultTimeout bounds one run of an evaluator that names no bound of its
// own. A scenario that needs longer says so in a directive.
const DefaultTimeout = time.Minute

// hasFuzz reports whether any of the requirements explores.
func hasFuzz(reqs []requirement.Requirement) bool {
	return slices.ContainsFunc(reqs, func(r requirement.Requirement) bool { return r.Kind == requirement.KindFuzz })
}
