package verify

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// BenchmarkSchedule measures the scheduler's own overhead with trivial checks,
// so a regression in wave computation or aggregation is visible separately from
// the cost of the tools it runs.
func BenchmarkSchedule(b *testing.B) {
	engine := &Engine{Logger: slog.New(slog.DiscardHandler), Concurrency: 4}
	checks := make([]Check, 0, 24)
	checks = append(checks, Check{
		ID:       admission.ProducerCompile,
		Produces: []admission.EvidenceKind{admission.KindCompileClean},
		run:      func(context.Context) (checkResult, error) { return checkResult{}, nil },
	})
	for i := range 23 {
		checks = append(checks, Check{
			ID:        fmt.Sprintf("check-%02d", i),
			DependsOn: []string{admission.ProducerCompile},
			Produces:  []admission.EvidenceKind{admission.EvidenceKind(fmt.Sprintf("kind-%02d", i))},
			run: func(context.Context) (checkResult, error) {
				return checkResult{evidence: []evidence.Evidence{{RuleID: "GH-X", File: "a.go"}}}, nil
			},
		})
	}
	sortChecks(checks)

	ctx := b.Context()
	b.ResetTimer()
	for b.Loop() {
		if _, err := engine.schedule(ctx, checks); err != nil {
			b.Fatal(err)
		}
	}
}

// TestTimeRegressionNeedsEvidenceBeyondTheMeasurementSpread is the
// false-positive guard, and this harness needed it twice.
//
// Comparing medians turned a machine's drift into a regression report for every
// benchmark at once, and interleaving fixed that. Separated sample ranges became
// the evidence, and then this harness rejected its own change on two benchmarks
// measuring under one percent apart on an idle machine: head's samples had been
// stretched by the base tree's suite running beside them, which separates two
// ranges describing identical code.
//
// So the budget is applied to the most conservative pairing the samples permit,
// head's fastest against base's slowest. A real regression of about the size of
// the budget goes unreported when the samples are spread, which is the right way
// round: a gate that cries wolf is switched off.
func TestTimeRegressionNeedsEvidenceBeyondTheMeasurementSpread(t *testing.T) {
	t.Parallel()
	noisy := func(values ...float64) tool.BenchResult {
		samples := make([]tool.BenchSample, 0, len(values))
		for _, v := range values {
			samples = append(samples, tool.BenchSample{NsPerOp: v})
		}
		return tool.BenchResult{Samples: samples}
	}
	cases := []struct {
		name       string
		base, head tool.BenchResult
		regressed  bool
	}{
		{"overlapping ranges are noise", noisy(70, 72, 90), noisy(80, 85, 88), false},
		{"unambiguously slower", noisy(70, 72, 74), noisy(100, 102, 104), true},
		{"inside the budget", noisy(100, 100, 100), noisy(105, 105, 105), false},
		// The case this harness rejected itself on: the medians are 45% apart and
		// the ranges do not overlap, but head's own samples span three quarters of
		// their own value, which is a machine under load rather than a measurement.
		{"a stretched head sample is not a measurement",
			noisy(414665, 420000, 424766), noisy(437071, 600000, 761580), false},
		// And the near miss the conservative pairing accepts: separated ranges
		// whose worst-case reading is still inside the budget.
		{"separated but inside the budget once spread is counted",
			noisy(70, 72, 74), noisy(85, 88, 90), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if _, got := timeRegression(c.base, c.head, 15); got != c.regressed {
				t.Fatalf("timeRegression = %t, want %t", got, c.regressed)
			}
		})
	}
}

// TestAComparisonNeedsEverySampleItTook holds the time comparison to the
// samples it was promised. With one sample a side has no spread, so a single
// reading taken under load would stand for the benchmark; the shortfall is
// reported instead of compared.
func TestAComparisonNeedsEverySampleItTook(t *testing.T) {
	t.Parallel()
	samples := func(n int, ns float64) tool.BenchResult {
		out := tool.BenchResult{}
		for range n {
			out.Samples = append(out.Samples, tool.BenchSample{NsPerOp: ns})
		}
		return out
	}
	full := tool.BenchSamples
	if _, short := undersampled("BenchmarkX", benchPair{samples(full, 50), samples(full, 98)}, full); short {
		t.Errorf("a benchmark with every sample on both sides was held back from the comparison")
	}
	for name, sides := range map[string][2]tool.BenchResult{
		"one head sample":  {samples(full, 50), samples(1, 98)},
		"one base sample":  {samples(1, 50), samples(full, 98)},
		"no sample at all": {samples(0, 50), samples(full, 98)},
	} {
		u, short := undersampled("BenchmarkX", benchPair{sides[0], sides[1]}, full)
		if !short || u.Kind != admission.KindBenchDelta || !strings.Contains(u.Reason, "too few to tell the change from the machine") {
			t.Errorf("%s: undersampled = %+v, %t; want the shortfall reported", name, u, short)
		}
	}
}

// benchTurns answers each benchmark run from a script: the n-th run in a
// directory reports the n-th reading of every benchmark scripted for it.
type benchTurns struct {
	// readings maps a directory to each benchmark's ns/op, one per run.
	readings map[string]map[string][]float64
	turn     map[string]int
	calls    []tool.Command
}

func (b *benchTurns) Run(_ context.Context, cmd tool.Command) (tool.Result, error) {
	b.calls = append(b.calls, cmd)
	n := b.turn[cmd.Dir]
	b.turn[cmd.Dir]++
	var out strings.Builder
	for name, values := range b.readings[cmd.Dir] {
		if n >= len(values) {
			continue
		}
		fmt.Fprintf(&out, `{"Action":"output","Package":"example.com/p","Test":%q,"Output":"%s-8 \t 1000\t %.0f ns/op\t 0 B/op\t 0 allocs/op\n"}`+"\n",
			name, name, values[n])
	}
	out.WriteString(`{"Action":"pass","Package":"example.com/p"}` + "\n")
	return tool.Result{Stdout: out.String()}, nil
}

// TestASlowdownIsReportedOnlyWhereASecondMeasurementShowsItToo is the third
// false-positive guard of the time comparison, and the one for a property of
// the whole sampling and not of one benchmark's samples.
//
// With many benchmarks measured tens of seconds apart on the two sides, one
// of them meets the machine's load at head on every turn and at base on none.
// Run on real history, the rule fired on seven commits and on six of them did
// not fire again. A benchmark the first sampling names is therefore measured
// again by itself, and that measurement says one of three things. Slower is a
// finding. Within the budget clears the benchmark. Samples too spread to say
// are neither: under load a slowdown of a half overlapped its own base more
// often than not, and reading that as cleared admitted it. Such a benchmark
// is measured again, and one that never settles is said to be unmeasured.
func TestASlowdownIsReportedOnlyWhereASecondMeasurementShowsItToo(t *testing.T) {
	t.Parallel()
	steady := func(ns float64) []float64 { return slices.Repeat([]float64{ns}, tool.BenchConfirmSamples) }
	// spreadBase and spreadHead are apart at the median by two thirds, and the
	// one slow base sample is slower than the fastest of head.
	spreadBase, spreadHead := []float64{140, 236, 150, 145, 160}, []float64{194, 540, 300, 250, 210}
	runner := &benchTurns{
		turn: map[string]int{},
		readings: map[string]map[string][]float64{
			"base": {
				"BenchmarkNoise": {100, 131, 99, 104, 101}, "BenchmarkSlower": steady(100), "BenchmarkGone": steady(100),
				// A slowdown of a quarter under a spread of eight percent: the
				// sides are apart on every sample, and the worst pairing, 122
				// against 108, is inside the budget.
				"BenchmarkAThirdSlower": {100, 104, 108, 102, 106},
				"BenchmarkInsideBudget": steady(100),
				"BenchmarkUnderLoad":    slices.Concat(spreadBase, []float64{141, 150, 158, 145, 148}),
				"BenchmarkJitter":       slices.Concat(spreadBase, steady(140)),
				"BenchmarkNeverSettles": slices.Concat(spreadBase, spreadBase, spreadBase),
			},
			"head": {
				"BenchmarkNoise": {103, 98, 128, 100, 102}, "BenchmarkSlower": steady(180), "BenchmarkGone": {100},
				"BenchmarkAThirdSlower": {125, 131, 122, 128, 135},
				"BenchmarkInsideBudget": steady(110),
				"BenchmarkUnderLoad":    slices.Concat(spreadHead, []float64{198, 220, 351, 240, 205}),
				"BenchmarkJitter":       slices.Concat(spreadHead, steady(143)),
				"BenchmarkNeverSettles": slices.Concat(spreadHead, spreadHead, spreadHead),
			},
		},
	}
	c := &comparison{
		engine: &Engine{Runner: runner, Logger: slog.New(slog.DiscardHandler)},
		base:   &target{root: "base"}, head: &target{root: "head"},
	}
	suspects := map[string]float64{}
	for name := range runner.readings["base"] {
		suspects[name] = 15
	}

	slower, short, err := c.confirmSlowdowns(t.Context(), []string{"./p"}, []string{"./p"}, suspects)
	if err != nil {
		t.Fatalf("confirmSlowdowns: %v", err)
	}
	var named []string
	for _, s := range slower {
		named = append(named, fmt.Sprintf("%s +%.0f%%", s.name, s.rise))
	}
	slices.Sort(named)
	if want := []string{"BenchmarkAThirdSlower +23%", "BenchmarkSlower +80%", "BenchmarkUnderLoad +49%"}; !slices.Equal(named, want) {
		t.Errorf("slower = %v, want the three a measurement shows apart and past the budget: %v", named, want)
	}
	var unmeasured []string
	for _, u := range short {
		if u.Kind != admission.KindBenchDelta {
			t.Errorf("unproducible kind = %s, want %s", u.Kind, admission.KindBenchDelta)
		}
		name, _, _ := strings.Cut(u.Reason, " ")
		unmeasured = append(unmeasured, name)
	}
	slices.Sort(unmeasured)
	if want := []string{"BenchmarkGone", "BenchmarkNeverSettles"}; !slices.Equal(unmeasured, want) {
		t.Errorf("unmeasured = %v, want the one that produced no samples and the one that never settled, said and not passed over: %v",
			unmeasured, want)
	}

	// Each round measures only what the last one left open.
	rounds := []string{
		"^(BenchmarkAThirdSlower|BenchmarkGone|BenchmarkInsideBudget|BenchmarkJitter|BenchmarkNeverSettles|BenchmarkNoise|BenchmarkSlower|BenchmarkUnderLoad)$",
		"^(BenchmarkJitter|BenchmarkNeverSettles|BenchmarkUnderLoad)$",
		"^(BenchmarkNeverSettles)$",
	}
	perRound := 2 * tool.BenchConfirmSamples
	if len(runner.calls) != len(rounds)*perRound {
		t.Fatalf("runs = %d, want %d rounds of %d a side", len(runner.calls), len(rounds), tool.BenchConfirmSamples)
	}
	for i, call := range runner.calls {
		if want := []string{"base", "head"}[i%2]; call.Dir != want {
			t.Fatalf("run %d was at %s, want the two revisions to alternate", i, call.Dir)
		}
		if asked := strings.Join(call.Args, " "); !strings.Contains(asked, "-bench "+rounds[i/perRound]+" ") {
			t.Fatalf("run %d measured something other than what was still open: %s", i, asked)
		}
	}

	if slower, short, err := c.confirmSlowdowns(t.Context(), []string{"./p"}, []string{"./p"}, nil); err != nil || slower != nil || short != nil {
		t.Errorf("no suspect: %+v, %+v, %v; want nothing measured and nothing said", slower, short, err)
	}
	if len(runner.calls) != len(rounds)*perRound {
		t.Errorf("a sampling that raised no question was measured again")
	}
}
