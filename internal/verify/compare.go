package verify

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// comparison runs the producers that need both snapshots at once. They cannot
// live in the per-tree DAG because a single tree carries no delta.
type comparison struct {
	engine *Engine
	head   *target
	base   *target
	// mutationRequired says the plan holds the mutation signal as an obligation
	// rather than as a probe, so a search in which no test notices anything
	// fails the claim instead of advising.
	mutationRequired bool
	// failing holds the identity of every test failure the candidate's own
	// suite reported. A test that fails there is already a finding, and the
	// producers that ask what else is true of it need to know.
	failing map[string]bool
	// outside names the changed files the repository holds outside this
	// module, by their path below the repository root.
	outside []string
}

func (c *comparison) checksFor(planned []admission.PlannedCheck) []Check {
	runners := map[string]runFunc{
		admission.ProducerAPICompat:    c.runAPICompat,
		admission.ProducerMaintainable: c.runMaintainability,
		admission.ProducerAntiWeaken:   c.runAntiWeakening,
		admission.ProducerBaseSuite:    c.runBaseSuite,
		admission.ProducerMutation:     c.runMutation,
		admission.ProducerBenchmark:    c.runBenchmarks,
		admission.ProducerDependency:   c.runDependencies,
		admission.ProducerRequirements: c.runRequirements,
	}
	checks := make([]Check, 0, len(planned))
	for _, p := range planned {
		run, ok := runners[p.ID]
		if !ok || !p.NeedsBase {
			continue
		}
		checks = append(checks, Check{ID: p.ID, Tool: p.Tool, Produces: p.Produces, run: run})
	}
	sortChecks(checks)
	return checks
}

// changedPackagePatterns returns the head packages that contain a changed file,
// which is the smallest set the comparison producers need to look at.
func (c *comparison) changedPackagePatterns() []string {
	dirs := map[string]bool{}
	for _, rel := range c.head.changed {
		if strings.HasSuffix(rel, ".go") {
			dirs[filepath.ToSlash(filepath.Dir(rel))] = true
		}
	}
	var out []string
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		out = append(out, "./"+dir)
	}
	return out
}

func (c *comparison) runAPICompat(ctx context.Context) (checkResult, error) {
	patterns := c.changedPackagePatterns()
	if len(patterns) == 0 {
		return checkResult{unproducible: []admission.Unproducible{{
			Kind:   admission.KindAPICompat,
			Reason: "no Go package in the change could be located for comparison",
			Remedy: "run verify from a worktree where the changed packages build",
		}}}, nil
	}
	headSurface, err := analyze.ExportSurface(ctx, c.head.root, patterns)
	if err != nil {
		return checkResult{}, err
	}
	baseSurface, err := analyze.ExportSurface(ctx, c.base.root, patterns)
	if err != nil {
		// A package that does not exist at base cannot have broken; its symbols
		// are additions.
		baseSurface = map[string]analyze.Exported{}
	}
	findings := analyze.APIBreakFindings(baseSurface, headSurface)
	if c.head.contract.AllowAPIBreak {
		for i := range findings {
			findings[i].Advisory = true
			findings[i].Message += " (permitted: the task contract sets allowApiBreak)"
		}
	}
	return checkResult{evidence: c.head.fromFindings(findings, "goharness")}, nil
}

func (c *comparison) runMaintainability(ctx context.Context) (checkResult, error) {
	headMetrics, err := analyze.ComputeMetrics(ctx, c.head.tree.FS(), c.head.files)
	if err != nil {
		return checkResult{}, err
	}
	baseMetrics, err := analyze.ComputeMetrics(ctx, c.base.tree.FS(), c.base.files)
	if err != nil {
		return checkResult{}, err
	}
	findings := analyze.MaintainabilityFindings(baseMetrics, headMetrics, c.head.generatedFiles)
	return checkResult{evidence: c.head.fromFindings(findings, "goharness")}, nil
}

func (c *comparison) runAntiWeakening(ctx context.Context) (checkResult, error) {
	headShapes, err := analyze.TestShapes(ctx, c.head.tree.FS(), c.head.files)
	if err != nil {
		return checkResult{}, err
	}
	baseShapes, err := analyze.TestShapes(ctx, c.base.tree.FS(), c.base.files)
	if err != nil {
		return checkResult{}, err
	}
	survives := func(dir string) bool {
		_, err := fs.Stat(c.head.tree.FS(), dir)
		return err == nil
	}
	findings := analyze.WeakeningFindings(baseShapes, headShapes, survives)
	return checkResult{evidence: c.head.fromFindings(findings, "goharness")}, nil
}

// runBenchmarks measures the packages the change edited, at both revisions.
//
// The scope is the changed packages and not the reverse-dependency closure,
// because the closure is what made this the most expensive check in the harness
// while measuring almost nothing: on a large module most of a run can go to
// benchmarks in a package whose measured functions call nothing the change
// touched. The obligation was activated by "a benchmark in a
// changed directory" in the first place, so answering it over exactly those
// directories is what was asked.
func (c *comparison) runBenchmarks(ctx context.Context) (checkResult, error) {
	changed := c.head.graph.SeedPackages(c.head.changed)
	patterns := c.head.graph.PatternsFor(changed)
	if len(patterns) == 0 {
		return checkResult{unproducible: unmeasurableBench(
			"no package the change edited could be benchmarked", benchRemedy)}, nil
	}
	// Named from the head scope so that both revisions measure the same packages
	// whatever the base tree happens to hold.
	basePatterns := c.base.graph.PatternsFor(changed)
	baseRun, headRun, err := c.sampleBenchmarks(ctx, basePatterns, patterns)
	if err != nil {
		return checkResult{}, err
	}

	var result checkResult
	// A benchmark that fails at both revisions measured nothing about the
	// change and is reported as the debt it is; one that fails only at head
	// ran at base, so the change is what broke it, and the claim it feeds
	// cannot be discharged around it.
	for _, name := range slices.Sorted(maps.Keys(headRun.Broken)) {
		broken := headRun.Broken[name]
		if _, atBase := baseRun.Broken[name]; !atBase {
			result.unproducible = append(result.unproducible, unmeasurableBench(
				name+" fails at head and ran at the base revision: "+broken.Output,
				"fix the benchmark; it ran before this change")...)
			continue
		}
		e := c.head.newEvidence(policy.RuleBenchBroken, "go test -bench", tool.GoVersion(),
			evidence.SeverityWarning, "", 0, 0, broken.Package,
			name+" fails at the base revision and at head, so it measures nothing: "+broken.Output)
		e.Identity = policy.RuleBenchBroken + " " + broken.Package + " " + name
		result.evidence = append(result.evidence, c.head.engine.Policy.Decorate(e))
	}

	common := tool.BenchmarkNames(baseRun.Results, headRun.Results)
	if len(common) == 0 && len(result.unproducible) == 0 {
		reason := "no benchmark ran at both base and head"
		if broken := slices.Sorted(maps.Keys(headRun.Broken)); len(broken) > 0 {
			reason += "; failing: " + strings.Join(broken, ", ")
		}
		result.unproducible = unmeasurableBench(reason, benchRemedy)
	}
	suspects := map[string]float64{}
	for _, name := range common {
		pair := benchPair{base: baseRun.Results[name], head: headRun.Results[name]}
		if short, ok := undersampled(name, pair, tool.BenchSamples); ok {
			result.unproducible = append(result.unproducible, short)
			continue
		}
		budget := c.head.contract.BudgetFor(name)
		if _, slower := timeRegression(pair.base, pair.head, budget.MaxTimeIncreasePercent); slower {
			suspects[name] = budget.MaxTimeIncreasePercent
		}
		result.evidence = append(result.evidence, c.allocEvidence(name, pair, budget.MaxAllocIncreasePercent)...)
	}
	slower, short, err := c.confirmSlowdowns(ctx, basePatterns, patterns, suspects)
	if err != nil {
		return checkResult{}, err
	}
	result.unproducible = append(result.unproducible, short...)
	for _, s := range slower {
		baseFastest, baseSlowest := s.pair.base.RangeNs()
		headFastest, headSlowest := s.pair.head.RangeNs()
		result.evidence = append(result.evidence, c.head.engine.Policy.Decorate(c.head.newEvidence(
			policy.RuleBenchTimeDelta, "go test -bench", tool.GoVersion(),
			evidence.SeverityError, "", 0, 0, "",
			fmt.Sprintf("%s slowed by %.1f%% past the %.0f%% budget: measured again by itself, every head sample "+
				"(%.0f to %.0f ns/op) is slower than every base sample (%.0f to %.0f ns/op)",
				s.name, s.rise, s.budget, headFastest, headSlowest, baseFastest, baseSlowest))))
	}
	return result, nil
}

// benchPair is one benchmark as measured at both revisions.
type benchPair struct {
	base, head tool.BenchResult
}

// slowdown is a benchmark two measurements found slower past its budget.
type slowdown struct {
	name         string
	rise, budget float64
	// pair holds the second measurement, the one taken under like conditions.
	pair benchPair
}

// confirmRounds bounds how often a benchmark is measured again before its
// samples are called too spread to say.
const confirmRounds = 3

// confirmSlowdowns measures again, by themselves, the benchmarks a first
// sampling found slower. It returns the ones that are slower there too, and
// names the ones no measurement could settle.
//
// The first sampling runs every benchmark of the changed packages at one
// revision and then at the other, beside the run's other checks. Tens of
// seconds pass between a benchmark's two turns, and among enough benchmarks
// one meets the machine's load at head on every turn and at base on none: on
// the history of fourteen published libraries the rule fired in seven commits
// and in six of them not on a second run. So the first sampling raises the
// question. Run alone, a turn takes about a second and both revisions see the
// same load; a benchmark is measured there until the measurement says slower
// or within the budget. suspects maps each name to its budget.
func (c *comparison) confirmSlowdowns(
	ctx context.Context, basePatterns, headPatterns []string, suspects map[string]float64,
) ([]slowdown, []admission.Unproducible, error) {
	var (
		slower []slowdown
		short  []admission.Unproducible
	)
	pending := slices.Sorted(maps.Keys(suspects))
	spread := map[string]benchPair{}
	for round := 0; round < confirmRounds && len(pending) > 0; round++ {
		measured, err := c.measureAlone(ctx, basePatterns, headPatterns, pending)
		if err != nil {
			return nil, nil, err
		}
		var unsettled []string
		for _, name := range pending {
			pair := measured[name]
			if missing, ok := undersampled(name, pair, tool.BenchConfirmSamples); ok {
				short = append(short, missing)
				continue
			}
			rise, said := slowerAlone(pair, suspects[name])
			c.engine.Logger.Info("benchmark measured again", "name", name, "says", string(said), "risePercent", rise)
			switch said {
			case saysSlower:
				slower = append(slower, slowdown{name: name, rise: rise, budget: suspects[name], pair: pair})
			case saysSpread:
				unsettled = append(unsettled, name)
				spread[name] = pair
			case saysWithin:
			}
		}
		pending = unsettled
	}
	for _, name := range pending {
		baseFastest, baseSlowest := spread[name].base.RangeNs()
		headFastest, headSlowest := spread[name].head.RangeNs()
		short = append(short, admission.Unproducible{
			Kind: admission.KindBenchDelta,
			Reason: fmt.Sprintf("%s was slower in the first sampling, and measured again by itself %d times its samples "+
				"stayed too spread to say whether it is (last: base %.0f to %.0f ns/op, head %.0f to %.0f ns/op)",
				name, confirmRounds, baseFastest, baseSlowest, headFastest, headSlowest),
			Remedy: "run verify again while the machine is doing less; what is in doubt is the measurement",
		})
	}
	return slower, short, nil
}

// measureAlone takes one measurement of the named benchmarks and no others,
// alternating between the two revisions.
func (c *comparison) measureAlone(
	ctx context.Context, basePatterns, headPatterns, names []string,
) (map[string]benchPair, error) {
	base, head := map[string]tool.BenchResult{}, map[string]tool.BenchResult{}
	for range tool.BenchConfirmSamples {
		baseSample, err := tool.RunBenchmarksNamed(ctx, c.engine.Runner, c.base.root, basePatterns, names)
		if err != nil {
			return nil, err
		}
		headSample, err := tool.RunBenchmarksNamed(ctx, c.engine.Runner, c.head.root, headPatterns, names)
		if err != nil {
			return nil, err
		}
		tool.MergeBenchResults(base, baseSample.Results)
		tool.MergeBenchResults(head, headSample.Results)
	}
	out := make(map[string]benchPair, len(names))
	for _, name := range names {
		out[name] = benchPair{base: base[name], head: head[name]}
	}
	return out, nil
}

// said is what one measurement of a benchmark alone says about a slowdown.
type said string

const (
	// saysSlower: every head sample is slower than every base sample, and the
	// medians are apart by more than the budget.
	saysSlower said = "slower"
	// saysWithin: the medians are within the budget of each other, so the
	// first sampling met load and not a change.
	saysWithin said = "within"
	// saysSpread: the medians are apart by more than the budget and the
	// samples of the two sides overlap. That neither confirms the slowdown nor
	// clears it, and counting it as either would be a guess.
	saysSpread said = "spread"
)

// slowerAlone reads one measurement of a benchmark taken alone.
//
// The first sampling puts the budget on its worst pairing because its two
// sides are measured under different conditions, and spread is all it has to
// tell load from change. Here the sides alternate a second apart, so on code
// that did not change any ordering of the samples is as likely as another,
// and all of one side below all of the other is one ordering in 252. That
// settles whether there is a difference; the budget then applies to its
// size, which the medians say. Asking the worst pairing to clear the budget a
// second time lost a slowdown of a third on a busy machine.
func slowerAlone(pair benchPair, budgetPercent float64) (float64, said) {
	rise, over := regression(pair.base.MedianNs(), pair.head.MedianNs(), budgetPercent)
	if !over {
		return rise, saysWithin
	}
	_, baseSlowest := pair.base.RangeNs()
	if headFastest, _ := pair.head.RangeNs(); headFastest > baseSlowest {
		return rise, saysSlower
	}
	return rise, saysSpread
}

// undersampled reports a benchmark that came back with fewer samples than were
// taken on either side. The comparison below rests on the spread of each side's
// samples, and one sample has none: it would let a single reading taken while
// the machine was busy decide a verdict. A sample goes missing only when a run
// produced no measurement for it, which is a fact about the run and is said.
func undersampled(name string, pair benchPair, taken int) (admission.Unproducible, bool) {
	if len(pair.base.Samples) >= taken && len(pair.head.Samples) >= taken {
		return admission.Unproducible{}, false
	}
	return admission.Unproducible{
		Kind: admission.KindBenchDelta,
		Reason: fmt.Sprintf("%s produced %d of %d samples at the base revision and %d at head, "+
			"too few to tell the change from the machine", name, len(pair.base.Samples), taken, len(pair.head.Samples)),
		Remedy: "run verify again; if the count stays short, the benchmark's output is not being read and that is a fault to report",
	}, true
}

// sampleBenchmarks measures both revisions, alternating between them.
//
// Interleaving is the whole point. A machine's load drifts over the minutes a
// comparison takes, and measuring one revision to completion and then the other
// turns that drift into a regression report for every benchmark at once.
// Alternating gives both sides the same conditions, so what survives the
// comparison is the change rather than the weather.
func (c *comparison) sampleBenchmarks(
	ctx context.Context, basePatterns, headPatterns []string,
) (base, head tool.BenchRun, err error) {
	base = tool.BenchRun{Results: map[string]tool.BenchResult{}, Broken: map[string]tool.BrokenBenchmark{}}
	head = tool.BenchRun{Results: map[string]tool.BenchResult{}, Broken: map[string]tool.BrokenBenchmark{}}
	for range tool.BenchSamples {
		baseSample, err := tool.RunBenchmarks(ctx, c.engine.Runner, c.base.root,
			basePatterns, slices.Sorted(maps.Keys(base.Broken)))
		if err != nil {
			return tool.BenchRun{}, tool.BenchRun{}, err
		}
		headSample, err := tool.RunBenchmarks(ctx, c.engine.Runner, c.head.root,
			headPatterns, slices.Sorted(maps.Keys(head.Broken)))
		if err != nil {
			return tool.BenchRun{}, tool.BenchRun{}, err
		}
		tool.MergeBenchResults(base.Results, baseSample.Results)
		tool.MergeBenchResults(head.Results, headSample.Results)
		maps.Copy(base.Broken, baseSample.Broken)
		maps.Copy(head.Broken, headSample.Broken)
	}
	return base, head, nil
}

const benchRemedy = "add a Benchmark function to the changed package, or remove hot-path from the contract's declared risks"

func unmeasurableBench(reason, remedy string) []admission.Unproducible {
	return []admission.Unproducible{
		{Kind: admission.KindBenchDelta, Reason: reason, Remedy: remedy},
		{Kind: admission.KindAllocDelta, Reason: reason, Remedy: remedy},
	}
}

// allocEvidence reports a benchmark whose allocations rose past the budget.
// Allocation counts do not move with the machine's load, so one sampling
// settles them.
func (c *comparison) allocEvidence(name string, pair benchPair, budgetPercent float64) []evidence.Evidence {
	rise, regressed := regression(pair.base.MedianAllocs(), pair.head.MedianAllocs(), budgetPercent)
	if !regressed {
		return nil
	}
	return []evidence.Evidence{c.head.engine.Policy.Decorate(c.head.newEvidence(
		policy.RuleBenchAllocDelta, "go test -bench", tool.GoVersion(),
		evidence.SeverityError, "", 0, 0, "",
		fmt.Sprintf("%s allocations rose by %.1f%% (%.0f to %.0f allocs/op), past the %.0f%% budget",
			name, rise, pair.base.MedianAllocs(), pair.head.MedianAllocs(), budgetPercent)))}
}

// timeRegression reports a benchmark that got slower by more than its budget
// and did so beyond any doubt the samples leave.
//
// Beyond doubt is two tests, and the second one is the load test. The medians
// have to differ by more than the budget, and then the most optimistic reading of
// head, its fastest sample, has to exceed the budget against the most pessimistic
// reading of base, its slowest. Merely separating the ranges is not enough: a
// machine that is also running the other revision's test suite stretches head's
// samples upward by a few percent, which separates two ranges that describe
// identical code. This harness rejected its own change that way, over a
// difference measured at under one percent on an idle machine, and a gate that
// cries wolf spends the authority it needs.
func timeRegression(base, head tool.BenchResult, budgetPercent float64) (float64, bool) {
	rise, over := regression(base.MedianNs(), head.MedianNs(), budgetPercent)
	if !over {
		return rise, false
	}
	_, baseSlowest := base.RangeNs()
	headFastest, _ := head.RangeNs()
	_, beyondDoubt := regression(baseSlowest, headFastest, budgetPercent)
	return rise, beyondDoubt
}

// regression reports the percentage rise and whether it exceeds the budget.
func regression(base, head, budgetPercent float64) (float64, bool) {
	if base <= 0 {
		return 0, false
	}
	rise := (head - base) / base * 100
	return rise, rise > budgetPercent
}

// runDependencies reports the direct requirements head's go.mod carries that
// base's did not. The rule is advisory: a new dependency is a decision rather
// than a defect, and the finding exists so that the decision is seen as one
// instead of passing as a line in a lockfile.
func (c *comparison) runDependencies(_ context.Context) (checkResult, error) {
	headSrc, err := c.head.tree.ReadFile("go.mod")
	if err != nil {
		return checkResult{}, fmt.Errorf("reading go.mod at head: %w", err)
	}
	// A base without a go.mod required nothing, so every head requirement is
	// an addition; the module itself being new is the change's business.
	baseSrc, err := c.base.tree.ReadFile("go.mod")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return checkResult{}, fmt.Errorf("reading go.mod at base: %w", err)
	}
	direct := map[string]bool{}
	for _, req := range repo.ParseRequirements(string(baseSrc)) {
		if !req.Indirect {
			direct[req.Path] = true
		}
	}
	var out []evidence.Evidence
	for _, req := range repo.ParseRequirements(string(headSrc)) {
		if req.Indirect || direct[req.Path] {
			continue
		}
		e := c.head.newEvidence(policy.RuleNewDependency, "goharness", c.engine.Version,
			evidence.SeverityWarning, "go.mod", req.Line, 0, "",
			"change adds a direct requirement on "+req.Path+" "+req.Version)
		// The requirement is the identity: the version it was added at and the
		// line it landed on both move while the decision stays the same.
		e.Identity = policy.RuleNewDependency + " " + req.Path
		out = append(out, c.engine.Policy.Decorate(e))
	}
	return checkResult{evidence: out}, nil
}
