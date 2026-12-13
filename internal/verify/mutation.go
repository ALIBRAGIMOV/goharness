package verify

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/leakcheck"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// Mutation budgets. They bound the cost of the evidence, not its meaning: the
// engine reports INCONCLUSIVE rather than PASS when a budget runs out before
// any signal arrives.
const (
	MaxMutants       = 16
	MutantTimeout    = 60 * time.Second
	MutationBudget   = 5 * time.Minute
	mutationOverlays = "goharness-mutation-"

	// The deep budgets. A deep run offers every mutant to the tests, the faults
	// included, so it gets room for a real suite to answer each one.
	MaxMutantsDeep     = 240
	MutantTimeoutDeep  = 3 * time.Minute
	MutationBudgetDeep = 45 * time.Minute

	// A deep run measures each scope's tests once, unmutated, and gives a
	// mutant of that scope this multiple of the measurement plus this much,
	// never more than MutantTimeoutDeep. A mutant that turns a two-second
	// suite into one that never ends has said so long before three minutes
	// are up, and a change usually has several of them.
	mutantTimeFactor = 10
	mutantTimeSlack  = 20 * time.Second

	// maxReportedSurvivors keeps a badly tested change readable: the first few
	// survivors already prove the tests do not observe the change. A deep run
	// was asked for the list, and gets a longer one.
	maxReportedSurvivors     = 8
	maxReportedSurvivorsDeep = 40
)

// mutationLimits is what one depth gives the mutation check.
type mutationLimits struct {
	mutants    int
	perMutant  time.Duration
	budget     time.Duration
	survivors  int
	exhaustive bool
}

func (e effort) mutation() mutationLimits {
	if e.exhaustive {
		return mutationLimits{
			mutants: MaxMutantsDeep, perMutant: MutantTimeoutDeep, budget: MutationBudgetDeep,
			survivors: maxReportedSurvivorsDeep, exhaustive: true,
		}
	}
	return mutationLimits{
		mutants: MaxMutants, perMutant: MutantTimeout, budget: MutationBudget, survivors: maxReportedSurvivors,
	}
}

// runMutation injects deliberate defects into the functions the change touched
// and reports whether any test noticed. The worktree is never written: each
// mutant is a temporary file applied through a go build overlay.
func (c *comparison) runMutation(ctx context.Context) (checkResult, error) {
	limits := c.engine.Behaviour.effort(c.engine.Mode).mutation()
	coverage := &MutationCoverage{Required: c.mutationRequired, Exhaustive: limits.exhaustive}
	targets, err := analyze.ChangedFunctions(ctx, c.base.tree.FS(), c.head.tree.FS(), c.head.changed)
	if err != nil {
		return checkResult{}, err
	}
	// A change that edits no function body, or whose functions offer the
	// operators nothing to damage, has nothing a test could fail to notice.
	// The obligation is discharged with the count that says so. Reporting it
	// unproducible made a test-only change and a one-line accessor changes
	// nobody could finish, with a remedy that asked for branches to exist.
	if len(targets) == 0 {
		return checkResult{mutation: coverage}, nil
	}
	set, err := analyze.GenerateMutants(ctx, c.head.tree.FS(), targets,
		analyze.MutantOptions{Limit: limits.mutants, Faults: limits.exhaustive})
	if err != nil {
		return checkResult{}, err
	}
	coverage.Targets, coverage.UnmutatedTargets = len(targets), set.Unmutated
	coverage.Candidates, coverage.Mutants = set.Candidates, len(set.Mutants)
	if len(set.Mutants) == 0 {
		return checkResult{mutation: coverage}, nil
	}

	budget, cancel := context.WithTimeout(ctx, limits.budget)
	defer cancel()

	outcome, err := c.runMutants(budget, set.Mutants, limits)
	if err != nil {
		return checkResult{}, err
	}
	result := c.mutationVerdict(outcome, limits)
	coverage.Packages, coverage.PackagesNoticed = len(outcome.packages), len(outcome.noticed)
	coverage.Ran, coverage.Killed, coverage.Survived = outcome.ran, outcome.killed, len(outcome.survived)
	coverage.Unbuilt, coverage.TimedOut = outcome.unbuilt, outcome.timedOut
	coverage.NotRun = coverage.Mutants - outcome.ran - outcome.unbuilt - outcome.timedOut
	result.mutation = coverage
	return result, nil
}

type mutationOutcome struct {
	killed   int
	survived []analyze.Mutant
	ran      int
	timedOut int
	unbuilt  int
	// unconfirmed counts mutants that survived the tests nearest them and whose
	// wider search did not finish, so neither answer was established.
	unconfirmed int
	// unjudged counts mutants that were not run because the tests they would
	// have been offered to fail without them.
	unjudged int
	// packages names every package a mutant was generated in, and noticed the
	// ones where a test failed on one.
	packages map[string]bool
	noticed  map[string]bool
}

// runMutants offers every mutant to the tests written for the code it damaged,
// and only then, if none of them noticed, to the tests further away.
//
// The two passes exist because the two questions have very different prices. A
// mutant killed by its own package's tests answers the whole obligation in
// seconds, and one kill is all the evidence this claim asks for. Widening to the
// importers is what keeps a survivor honest, since a test one package away can
// still be the one watching, but in a repository with a slow suite that search
// costs minutes per mutant. Paying it only when the near tests noticed nothing
// is what makes mutation evidence affordable on a real codebase.
func (c *comparison) runMutants(
	ctx context.Context, mutants []analyze.Mutant, limits mutationLimits,
) (outcome mutationOutcome, err error) {
	dir, err := os.MkdirTemp("", mutationOverlays)
	if err != nil {
		return mutationOutcome{}, fmt.Errorf("creating mutation workspace: %w", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil && err == nil {
			err = fmt.Errorf("removing mutation workspace: %w", rmErr)
		}
	}()
	run := mutantRunner{c: c, dir: dir, perMutant: limits.perMutant}
	if limits.exhaustive {
		return run.every(ctx, mutants)
	}

	outcome, survivors, err := run.nearPass(ctx, mutants)
	if err != nil {
		return mutationOutcome{}, err
	}
	if outcome.killed == 0 {
		if err := run.widePass(ctx, survivors, &outcome); err != nil {
			return mutationOutcome{}, err
		}
	} else {
		outcome.survived = unnoticed(survivors, outcome.noticed)
	}
	return outcome, nil
}

// mutantRunner offers mutants to tests inside one scratch directory.
type mutantRunner struct {
	c         *comparison
	dir       string
	perMutant time.Duration
}

// every offers each mutant to the tests nearest it and, if they notice
// nothing, to the tests one import away, with several mutants in flight.
//
// This is the path that answers how much of the change the tests observe,
// where the first-kill path only answers whether they observe any of it. The
// two cost very differently, which is why this one is asked for. Each goroutine
// writes its own slot and has returned by the time Wait does; the slots are
// folded in mutant order, so the report does not depend on which run finished
// first.
func (r mutantRunner) every(ctx context.Context, mutants []analyze.Mutant) (mutationOutcome, error) {
	scopes := make([][]string, len(mutants))
	for i, mutant := range mutants {
		scopes[i] = r.c.nearScope(mutant)
	}
	bounds := r.calibrate(ctx, scopes)
	attempts := make([]mutantResult, len(mutants))
	group, gctx := errgroup.WithContext(ctx)
	group.SetLimit(max(1, runtime.GOMAXPROCS(0)/2))
	for i, mutant := range mutants {
		group.Go(func() error {
			if budgetExhausted(ctx) {
				return nil
			}
			bound := bounds[scopeKey(scopes[i])]
			if bound.failing {
				attempts[i] = mutantResult{unjudged: true}
				return nil
			}
			attempt, err := r.one(gctx, i, mutant, scopes[i], bound.limit)
			if err == nil && attempt.ran && !attempt.killed {
				attempt, err = r.wider(gctx, i, mutant, attempt)
			}
			attempts[i] = attempt
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return mutationOutcome{}, err
	}
	outcome := mutationOutcome{packages: map[string]bool{}, noticed: map[string]bool{}}
	for i, attempt := range attempts {
		mutant := mutants[i]
		outcome.packages[mutant.Package] = true
		switch {
		case attempt.killed:
			outcome.ran++
			outcome.killed++
			outcome.noticed[mutant.Package] = true
		case attempt.ran:
			outcome.ran++
			outcome.survived = append(outcome.survived, mutant)
		case attempt.timedOut:
			outcome.timedOut++
		case attempt.unbuilt:
			outcome.unbuilt++
		case attempt.unjudged:
			outcome.unjudged++
		}
	}
	return outcome, nil
}

func scopeKey(patterns []string) string { return strings.Join(patterns, "\x00") }

// scopeBound is what one unmutated run of a scope's tests established.
type scopeBound struct {
	// limit is how long a mutant of the scope is given.
	limit time.Duration
	// failing says the scope's tests fail with no mutant applied. A mutant that
	// fails them has shown nothing, so none is offered to them.
	failing bool
}

// calibrate runs each distinct scope's tests once on the unmutated tree and
// returns what a mutant of that scope is held to.
//
// The runs are one at a time, so each measurement is of the suite and not of a
// machine busy with its neighbours; the factor then covers mutants running
// several at once. A scope whose run could not be read keeps the whole
// per-mutant bound, which is what it had before there was a measurement. The
// measurements decide only how long a run that is not finishing is waited for,
// and they are in no report.
func (r mutantRunner) calibrate(ctx context.Context, scopes [][]string) map[string]scopeBound {
	bounds := map[string]scopeBound{}
	for _, patterns := range scopes {
		key := scopeKey(patterns)
		if _, measured := bounds[key]; measured || len(patterns) == 0 {
			continue
		}
		bounds[key] = scopeBound{limit: r.perMutant}
		if budgetExhausted(ctx) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, r.perMutant)
		started := time.Now()
		outcome, err := tool.RunTestsWithOverlay(attempt, r.c.engine.Runner, r.c.head.root, "", patterns)
		took := time.Since(started)
		cancel()
		switch {
		case err != nil:
		case outcome == tool.OverlayPassed:
			bounds[key] = scopeBound{limit: min(r.perMutant, mutantTimeSlack+mutantTimeFactor*took)}
		default:
			bounds[key] = scopeBound{failing: true}
		}
	}
	return bounds
}

// wider offers a mutant its own package's tests did not notice to the tests
// one import away. A wider search that did not finish leaves the nearer answer
// standing: the mutant ran and nothing was seen to notice it.
func (r mutantRunner) wider(ctx context.Context, index int, mutant analyze.Mutant, near mutantResult) (mutantResult, error) {
	wide := r.c.wideScope(mutant)
	if len(wide) <= 1 {
		return near, nil
	}
	attempt, err := r.one(ctx, index, mutant, wide, r.perMutant)
	if err != nil || !attempt.killed {
		return near, err
	}
	return attempt, nil
}

// unnoticed keeps the survivors of the packages where no test noticed any
// mutant. A survivor beside a kill in its own package is one site the tests
// miss in code they are otherwise shown to observe; a package with survivors
// and no kill is code the tests were not shown to observe at all.
func unnoticed(survivors []candidate, noticed map[string]bool) []analyze.Mutant {
	var out []analyze.Mutant
	for _, s := range survivors {
		if !noticed[s.mutant.Package] {
			out = append(out, s.mutant)
		}
	}
	return out
}

// candidate is a mutant that survived the tests closest to it, kept with the
// index that names its overlay file.
type candidate struct {
	index  int
	mutant analyze.Mutant
}

// runNearPass offers each mutant to the tests of the package it damaged, and
// leaves a package alone once one of its mutants has been killed.
//
// One kill discharges the obligation. Ending the whole pass there admits a
// change of many packages on one mutant in the first of them, while the report
// counts every mutant that was generated. Stopping per package keeps the price
// of a healthy single-package change at one test run and makes the evidence of
// a wide change say which of its packages a test was seen to watch. After the first kill a package whose mutant ran out of time is left
// alone as well: the obligation is already met, and what remains is depth that
// is not worth another minute of a slow suite.
func (r mutantRunner) nearPass(ctx context.Context, mutants []analyze.Mutant) (mutationOutcome, []candidate, error) {
	outcome := mutationOutcome{packages: map[string]bool{}, noticed: map[string]bool{}}
	settled := map[string]bool{}
	var survivors []candidate
	for i, mutant := range mutants {
		outcome.packages[mutant.Package] = true
		if settled[mutant.Package] || budgetExhausted(ctx) {
			continue
		}
		scope := r.c.nearScope(mutant)
		if len(scope) == 0 {
			continue
		}
		// This path makes no unmutated run of its own. What it knows of the
		// suite as it stands is what the run's test evidence already says.
		if r.c.failsAsItStands(scope) {
			outcome.unjudged++
			continue
		}
		attempt, err := r.one(ctx, i, mutant, scope, r.perMutant)
		if err != nil {
			return outcome, nil, err
		}
		switch {
		case attempt.timedOut:
			outcome.timedOut++
			settled[mutant.Package] = outcome.killed > 0
		case attempt.unbuilt:
			outcome.unbuilt++
		case attempt.killed:
			outcome.ran++
			outcome.killed++
			outcome.noticed[mutant.Package] = true
			settled[mutant.Package] = true
		case attempt.ran:
			outcome.ran++
			outcome.survived = append(outcome.survived, mutant)
			survivors = append(survivors, candidate{index: i, mutant: mutant})
		}
	}
	return outcome, survivors, nil
}

// runWidePass gives each survivor the tests of the packages that import it. A
// kill there is still a kill; a survivor whose wider search ran out of time is
// dropped from the survivor list, because reporting weak tests on the strength
// of a search that did not finish would be an accusation the run cannot support.
func (r mutantRunner) widePass(ctx context.Context, survivors []candidate, outcome *mutationOutcome) error {
	var confirmed []analyze.Mutant
	for _, s := range survivors {
		if budgetExhausted(ctx) {
			break
		}
		scope := r.c.wideScope(s.mutant)
		if len(scope) == 0 {
			confirmed = append(confirmed, s.mutant)
			continue
		}
		// A wider scope whose tests fail without the mutant can neither kill
		// it nor confirm that it survives.
		if r.c.failsAsItStands(scope) {
			outcome.unconfirmed++
			continue
		}
		attempt, err := r.one(ctx, s.index, s.mutant, scope, r.perMutant)
		if err != nil {
			return err
		}
		switch {
		case attempt.killed:
			outcome.killed++
		case attempt.ran:
			confirmed = append(confirmed, s.mutant)
		default:
			outcome.unconfirmed++
		}
	}
	outcome.survived = confirmed
	return nil
}

// failsAsItStands reports whether the change's own suite failed a test in any
// of the packages a mutant would be offered to. A mutant that "fails" tests
// which fail without it has been noticed by nothing.
func (c *comparison) failsAsItStands(patterns []string) bool {
	for identity := range c.failing {
		// The identity of a test failure is its rule, its package and its test.
		fields := strings.Fields(identity)
		if len(fields) >= 2 && slices.Contains(patterns, fields[1]) {
			return true
		}
	}
	return false
}

// budgetExhausted reports whether the mutation budget has run out. A spent
// budget ends the search with whatever it has established by then; that is an
// expected outcome of a bounded search, not a failure, so it never travels as
// an error.
func budgetExhausted(ctx context.Context) bool {
	return ctx.Err() != nil
}

// mutantResult is what one mutant's run established, if anything.
type mutantResult struct {
	killed   bool
	ran      bool
	timedOut bool
	// unbuilt means the mutant did not compile, so no test saw it. It is not
	// a kill: go test exits 1 either way, and a compiler error standing in
	// for a test once discharged the whole test-effectiveness claim.
	unbuilt bool
	// unjudged means the tests the mutant would have been offered to fail
	// without it, so it was not run.
	unjudged bool
}

// one applies one mutant through a build overlay and runs one scope of tests
// against it. Every mutant has a directory of its own, because the overlay
// file has one name and several mutants may be in flight.
func (r mutantRunner) one(
	ctx context.Context, index int, mutant analyze.Mutant, patterns []string, limit time.Duration,
) (mutantResult, error) {
	if len(patterns) == 0 {
		return mutantResult{}, nil
	}
	c := r.c
	dir := filepath.Join(r.dir, fmt.Sprintf("mutant-%03d", index))
	replacements, err := writeMutant(dir, c.head.root, mutant)
	if err != nil {
		return mutantResult{}, err
	}
	overlay, err := tool.OverlayPath(dir, replacements)
	if err != nil {
		return mutantResult{}, err
	}

	c.engine.Logger.Debug("running mutant",
		slog.String("file", mutant.File),
		slog.Int("line", mutant.Line),
		slog.String("operator", mutant.Operator),
		slog.Any("scope", patterns))

	attempt, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	outcome, err := tool.RunTestsWithOverlay(attempt, c.engine.Runner, c.head.root, overlay, patterns)
	if err != nil {
		// A mutant that runs out of time is not evidence either way; it simply
		// did not run, and the budget accounting treats it as such. The mutation
		// budget expiring cancels this attempt too, so it arrives here as well
		// and no deadline ever escapes as a failure.
		if attempt.Err() != nil {
			return mutantResult{timedOut: true}, nil
		}
		return mutantResult{}, err
	}
	switch outcome {
	case tool.OverlayNotBuilt:
		return mutantResult{unbuilt: true}, nil
	case tool.OverlayFailed:
		return mutantResult{killed: true, ran: true}, nil
	default:
		return mutantResult{ran: true}, nil
	}
}

// nearScope is the mutated package itself, or its importers when it carries no
// tests of its own and so has nothing near enough to notice.
func (c *comparison) nearScope(mutant analyze.Mutant) []string {
	pkgPath, ok := c.head.graph.PackageForFile(mutant.File)
	if !ok {
		return nil
	}
	if !c.headPackageHasTests(pkgPath) {
		return c.wideScope(mutant)
	}
	return c.head.graph.PatternsFor([]string{pkgPath})
}

// wideScope is the mutated package together with everything that imports it.
func (c *comparison) wideScope(mutant analyze.Mutant) []string {
	pkgPath, ok := c.head.graph.PackageForFile(mutant.File)
	if !ok {
		return nil
	}
	return c.head.graph.PatternsFor(
		c.head.graph.Affected([]string{pkgPath}, change.ScopeDirectDependents))
}

// headPackageHasTests reports whether a package carries test files of its own.
// A listing error means the same thing to this decision as no tests: use the
// wider scope, which can only find more.
func (c *comparison) headPackageHasTests(pkgPath string) bool {
	dir, _, ok := c.head.graph.DirAndName(pkgPath)
	if !ok {
		return false
	}
	hasTests, err := leakcheck.HasTestFiles(c.head.tree.FS(), c.head.rel(dir))
	return err == nil && hasTests
}

// writeMutant puts a mutant's files in its own directory and returns the
// overlay entries that apply them to the tree.
func writeMutant(dir, root string, mutant analyze.Mutant) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating mutant directory: %w", err)
	}
	source := filepath.Join(dir, "mutant.go")
	if err := os.WriteFile(source, mutant.Source, 0o600); err != nil {
		return nil, fmt.Errorf("writing mutant source: %w", err)
	}
	replacements := map[string]string{filepath.Join(root, filepath.FromSlash(mutant.File)): source}
	if mutant.Support != nil {
		support := filepath.Join(dir, analyze.SupportFileName)
		if err := os.WriteFile(support, mutant.Support, 0o600); err != nil {
			return nil, fmt.Errorf("writing mutant support file: %w", err)
		}
		replacements[filepath.Join(root, filepath.FromSlash(mutant.Package), analyze.SupportFileName)] = support
	}
	return replacements, nil
}

// mutationVerdict turns what the mutants established into findings and gaps.
//
// Where the obligation is required, which is where the change edits tests, a
// search that established nothing leaves it open and a search in which no test
// noticed anything fails it. Where the check is a probe of a change that came
// with no test, neither happens: there is no edited test to hold to account,
// so what it found is reported as advice and what it could not find out is in
// the counts.
func (c *comparison) mutationVerdict(outcome mutationOutcome, limits mutationLimits) checkResult {
	if !c.mutationRequired || limits.exhaustive && outcome.killed > 0 {
		return checkResult{evidence: c.survivorEvidence(outcome, limits)}
	}
	switch {
	case outcome.ran == 0 && outcome.unjudged > 0:
		return checkResult{unproducible: mutationUnproducible(
			fmt.Sprintf("the tests %d mutant(s) would be offered to fail on the change as it stands, "+
				"and a mutant that fails them shows nothing", outcome.unjudged),
			"make the tests of the changed packages pass, then run verify again")}
	case outcome.ran == 0 && outcome.timedOut > 0:
		return checkResult{unproducible: mutationUnproducible(
			fmt.Sprintf("%d mutant run(s) ran out of time before any test could report, each given at most %s",
				outcome.timedOut, limits.perMutant),
			"shorten the tests covering the changed functions, or make the change smaller")}
	case outcome.ran == 0 && outcome.unbuilt > 0:
		return checkResult{unproducible: mutationUnproducible(
			fmt.Sprintf("%d mutant(s) did not compile, so no test could observe them", outcome.unbuilt),
			"give the changed functions a comparison, boolean or error return that a test observes; "+
				"a mutant that does not build is not evidence either way")}
	case outcome.ran == 0:
		return checkResult{unproducible: mutationUnproducible(
			"no test covered the mutated packages within the mutation budget",
			"add a test that exercises the changed functions, then run verify again")}
	case outcome.killed > 0:
		return checkResult{evidence: c.unnoticedEvidence(outcome.survived)}
	case len(outcome.survived) == 0:
		return checkResult{unproducible: mutationUnproducible(
			fmt.Sprintf("%d mutant(s) survived the tests nearest them and the wider search did not finish in time",
				outcome.unconfirmed),
			"add a test in the changed package that observes the change, so the answer arrives before the budget does")}
	default:
		reported := survivorsWithin(outcome.survived, limits.survivors)
		out := make([]evidence.Evidence, 0, len(reported))
		for _, mutant := range reported {
			out = append(out, c.head.engine.Policy.Decorate(c.head.newEvidence(
				policy.RuleMutantsSurvived, "go test -overlay", tool.GoVersion(),
				evidence.SeverityError, mutant.File, mutant.Line, 0, "",
				"tests still pass with "+mutant.Description+", so they execute this code without observing it")))
		}
		return checkResult{evidence: out}
	}
}

// survivorEvidence reports surviving mutants as advice, each under the rule
// that says what kind of gap it is: a failure at a boundary nothing observes, a
// package none of whose mutants was noticed, or one site the tests miss in code
// they otherwise watch.
func (c *comparison) survivorEvidence(outcome mutationOutcome, limits mutationLimits) []evidence.Evidence {
	reported := survivorsWithin(outcome.survived, limits.survivors)
	out := make([]evidence.Evidence, 0, len(reported))
	for _, mutant := range reported {
		rule, message := policy.RuleMutantSurvived,
			"the tests still pass with "+mutant.Description+"; a test that observes this line would fail"
		switch {
		case mutant.Fault:
			rule = policy.RuleFaultUnobserved
			message = "the tests still pass with " + mutant.Description +
				"; either the code is meant to absorb that and no test says so, or no test would notice the day it happens"
		case !outcome.noticed[mutant.Package]:
			rule = policy.RuleMutantUnnoticed
			message = "the tests still pass with " + mutant.Description +
				", and no mutant of what the change wrote in this package was noticed by any of them"
		}
		out = append(out, c.head.engine.Policy.Decorate(c.head.newEvidence(rule, "go test -overlay",
			tool.GoVersion(), evidence.SeverityWarning, mutant.File, mutant.Line, 0, "", message)))
	}
	return out
}

// unnoticedEvidence reports, as advisory rows, the mutants that survived in
// packages where no test noticed any, in a change another package's kill
// already admitted. Only the package's own tests were tried: the wider search
// is paid for when nothing was killed anywhere, and saying more than "its own
// tests" here would claim a search that was not made.
func (c *comparison) unnoticedEvidence(survived []analyze.Mutant) []evidence.Evidence {
	reported := survivorsWithin(survived, maxReportedSurvivors)
	out := make([]evidence.Evidence, 0, len(reported))
	for _, mutant := range reported {
		out = append(out, c.head.engine.Policy.Decorate(c.head.newEvidence(
			policy.RuleMutantUnnoticed, "go test -overlay", tool.GoVersion(),
			evidence.SeverityWarning, mutant.File, mutant.Line, 0, "",
			"the tests of this package still pass with "+mutant.Description+
				", and no mutant of what the change wrote in this package was noticed by them")))
	}
	return out
}

func mutationUnproducible(reason, remedy string) []admission.Unproducible {
	return []admission.Unproducible{{
		Kind: admission.KindMutationSignal, Reason: reason, Remedy: remedy,
	}}
}

// survivorsWithin caps how many surviving mutants are reported, so a badly
// tested change produces a readable report rather than a wall of findings.
func survivorsWithin(mutants []analyze.Mutant, limit int) []analyze.Mutant {
	if len(mutants) <= limit {
		return mutants
	}
	return slices.Clone(mutants[:limit])
}
