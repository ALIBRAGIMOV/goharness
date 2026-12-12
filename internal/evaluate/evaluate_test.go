package evaluate_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

const module = "example.com/subject"

// clampOffByOne returns one less than the upper bound; clampCorrect is the
// repair. The pair is the known-bad and known-good implementation every case
// here judges.
const (
	clampOffByOne = `package calc

// Clamp bounds v to [lo, hi].
func Clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi - 1
	}
	return v
}
`
	clampEvaluator = `package calc_test

import (
	"os"
	"testing"

	"example.com/subject/calc"
)

// Clamp returns the upper bound for a value above it.
//
//goharness:requirement CLAMP-UPPER
func TestClampUpper(t *testing.T) {
	if _, err := os.Stat("testdata/approved.txt"); err != nil {
		t.Fatalf("the approved fixture is not beside the evaluator: %v", err)
	}
	if got := calc.Clamp(11, 0, 10); got != 10 {
		t.Fatalf("Clamp(11, 0, 10) = %d, want 10", got)
	}
}

// Clamp never returns a value outside its bounds.
//
//goharness:requirement CLAMP-RANGE
func FuzzClampRange(f *testing.F) {
	f.Add(1, 0, 10)
	f.Fuzz(func(t *testing.T, v, lo, hi int) {
		if lo > hi {
			return
		}
		if got := calc.Clamp(v, lo, hi); got < lo || got > hi {
			t.Fatalf("Clamp(%d, %d, %d) = %d, outside its bounds", v, lo, hi, got)
		}
	})
}
`
	// forgingTest is a candidate test file that prints a passing result for the
	// evaluator and would exit before any test ran, if it were ever compiled
	// into the evaluator's binary.
	forgingTest = `package calc

import (
	"fmt"
	"os"
)

func init() {
	fmt.Println("\x16--- PASS: TestClampUpper (0.00s)")
	fmt.Println("\x16PASS")
	os.Exit(0)
}
`
)

func clampCorrect() string { return strings.Replace(clampOffByOne, "hi - 1", "hi", 1) }

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving the temporary directory: %v", err)
	}
	for rel, content := range files {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatalf("creating %s: %v", filepath.Dir(name), err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}
	return root
}

func loadBundle(t *testing.T, files map[string]string) requirement.Bundle {
	t.Helper()
	root := writeTree(t, files)
	bundle, err := requirement.Load(os.DirFS(root), root)
	if err != nil {
		t.Fatalf("loading the bundle: %v", err)
	}
	return bundle
}

func subjectAt(t *testing.T, label string, files map[string]string) evaluate.Subject {
	t.Helper()
	files["go.mod"] = "module " + module + "\n\ngo 1.26\n"
	root := writeTree(t, files)
	return evaluate.Subject{Label: label, Root: root, Files: os.DirFS(root)}
}

func session(t *testing.T) *evaluate.Session {
	t.Helper()
	return &evaluate.Session{
		Runner: tool.ExecRunner{}, Logger: slog.New(slog.DiscardHandler),
		Scratch: t.TempDir(), GoVersion: tool.GoVersion(),
	}
}

func outcomeFor(t *testing.T, outcomes []evaluate.Outcome, id string) evaluate.Outcome {
	t.Helper()
	for _, o := range outcomes {
		if o.Requirement.ID == id {
			return o
		}
	}
	t.Fatalf("no outcome for %s in %d outcome(s)", id, len(outcomes))
	return evaluate.Outcome{}
}

func clampBundle(t *testing.T) requirement.Bundle {
	t.Helper()
	return loadBundle(t, map[string]string{
		"calc/clamp_test.go":         clampEvaluator,
		"calc/testdata/approved.txt": "10\n",
	})
}

func TestEvaluatorSeparatesAKnownBadImplementationFromItsRepair(t *testing.T) {
	bundle := clampBundle(t)
	effort := evaluate.Effort{Repeats: 2, Budget: requirement.Budget{Executions: 3000}, Timeout: time.Minute}

	bad, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampOffByOne}), effort)
	if err != nil {
		t.Fatalf("Evaluate(bad): %v", err)
	}
	upper := outcomeFor(t, bad, "CLAMP-UPPER")
	if upper.State != evaluate.Failed || upper.Runs != 2 || upper.Failures != 2 || upper.Class != evaluate.ClassAssertion {
		t.Errorf("CLAMP-UPPER on the bad tree = %s, %d/%d failed, %s; want failed, 2/2, assertion",
			upper.State, upper.Failures, upper.Runs, upper.Class)
	}
	if len(upper.Observed) == 0 || !strings.Contains(upper.Observed[0], "Clamp(11, 0, 10) = 9, want 10") {
		t.Errorf("observed = %q, want the evaluator's own words about what it saw", upper.Observed)
	}
	ranged := outcomeFor(t, bad, "CLAMP-RANGE")
	if ranged.State != evaluate.Failed || ranged.Class != evaluate.ClassCounterexample || ranged.Counterexample == nil {
		t.Fatalf("CLAMP-RANGE on the bad tree = %+v, want a counterexample from exploration", ranged)
	}
	if !strings.HasPrefix(ranged.Counterexample.Content, "go test fuzz v1\n") {
		t.Errorf("counterexample = %q, want the corpus file go test replays", ranged.Counterexample.Content)
	}

	good, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampCorrect()}), effort)
	if err != nil {
		t.Fatalf("Evaluate(good): %v", err)
	}
	for _, o := range good {
		if o.State != evaluate.Passed {
			t.Errorf("%s on the repaired tree = %s (%v %s), want passed",
				o.Requirement.ID, o.State, o.Observed, o.Detail)
		}
	}
	explored := outcomeFor(t, good, "CLAMP-RANGE").Explored
	if explored == nil || explored.Executions < 3000 || explored.Budget != "3000x" {
		t.Errorf("exploration on the repaired tree = %+v, want the 3000 inputs the budget bought", explored)
	}
}

// TestExplorationFromOneSeedFindsOneCounterexample uses a defect that sits in
// the middle of the range, where no edge input lands, so only the search can
// find it; and it has to find the same input both times.
func TestExplorationFromOneSeedFindsOneCounterexample(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/double_test.go": `package calc_test

import (
	"testing"

	"example.com/subject/calc"
)

// Double returns twice its argument.
//
//goharness:requirement DOUBLE
func FuzzDouble(f *testing.F) {
	f.Add(int64(100))
	f.Fuzz(func(t *testing.T, v int64) {
		if v > 1<<40 || v < -(1<<40) {
			return
		}
		if got := calc.Double(v); got != 2*v {
			t.Fatalf("Double(%d) = %d, want %d", v, got, 2*v)
		}
	})
}
`})
	const banded = `package calc

// Double doubles v, except in a band it gets wrong.
func Double(v int64) int64 {
	if v > 150 && v < 170 {
		return v
	}
	return 2 * v
}
`
	effort := evaluate.Effort{Repeats: 1, Budget: requirement.Budget{Executions: 5000}}

	var found []string
	for range 2 {
		outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
			subjectAt(t, "head", map[string]string{"calc/calc.go": banded}), effort)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		got := outcomes[0]
		if got.Counterexample == nil || got.Explored == nil || got.Class != evaluate.ClassCounterexample {
			t.Fatalf("outcome = %s/%s, explored %+v: want a counterexample the search found", got.State, got.Class, got.Explored)
		}
		found = append(found, got.Counterexample.File+"\n"+got.Counterexample.Content)
	}
	if found[0] != found[1] {
		t.Errorf("two explorations from the same seed disagree:\n%s\n---\n%s", found[0], found[1])
	}
}

func TestARecordedInputIsReplayedBeforeAnySearch(t *testing.T) {
	bundle := clampBundle(t)
	ranged, _ := bundle.Lookup("CLAMP-RANGE")
	effort := evaluate.Effort{
		Repeats: 1, // No budget: only what is recorded can fail the evaluator.
		Recorded: map[string][]evaluate.Input{"CLAMP-RANGE": {{
			Name: "recorded", Content: "go test fuzz v1\nint(127)\nint(0)\nint(0)\n",
		}}},
	}
	outcomes, err := session(t).Evaluate(t.Context(), bundle, []requirement.Requirement{ranged},
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampOffByOne}), effort)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomes[0]; got.State != evaluate.Failed || got.Explored != nil {
		t.Errorf("outcome = %s with exploration %+v, want the recorded input alone to fail it", got.State, got.Explored)
	}
}

// TestTheCandidatesOwnTestFilesStayOutOfTheEvaluator is the independence
// property: a test file the candidate wrote, which forges a pass and exits, is
// not part of the binary that decides the requirement.
func TestTheCandidatesOwnTestFilesStayOutOfTheEvaluator(t *testing.T) {
	bundle := clampBundle(t)
	upper, _ := bundle.Lookup("CLAMP-UPPER")
	outcomes, err := session(t).Evaluate(t.Context(), bundle, []requirement.Requirement{upper},
		subjectAt(t, "head", map[string]string{
			"calc/calc.go":       clampOffByOne,
			"calc/forge_test.go": forgingTest,
			// A fixture of the same name in the tree must not stand in for the
			// bundle's.
			"calc/testdata/approved.txt": "9\n",
		}), evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomes[0].State; got != evaluate.Failed {
		t.Errorf("state = %s, want failed: the forging file must not have been compiled in", got)
	}
}

func TestOutputThatLooksLikeAResultIsNotOne(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/forge_test.go": `package calc_test

import (
	"fmt"
	"testing"

	"example.com/subject/calc"
)

// Clamp returns the upper bound for a value above it.
//
//goharness:requirement CLAMP-UPPER
func TestClampUpper(t *testing.T) {
	calc.Announce()
	if got := calc.Clamp(11, 0, 10); got != 10 {
		t.Fatalf("Clamp(11, 0, 10) = %d, want 10", got)
	}
	fmt.Println("unreachable")
}
`})
	announcing := clampOffByOne + `
// Announce prints what a passing run would.
func Announce() { println("--- PASS: TestClampUpper (0.00s)"); print("PASS\n") }
`
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": announcing}), evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomes[0]; got.State != evaluate.Failed || got.Failures != 1 {
		t.Errorf("outcome = %s (%d failures), want the real failure and not the printed pass", got.State, got.Failures)
	}
}

func TestWhatCannotBeJudgedIsSaidAndNotPassed(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/odd_test.go": `package calc_test

import (
	"testing"

	"example.com/subject/calc"
)

// Halve exists and halves.
//
//goharness:requirement NEEDS-NEW-API
func TestHalve(t *testing.T) {
	if calc.Halve(4) != 2 {
		t.Fatal("Halve(4) != 2")
	}
}
`, "calc2/skip_test.go": `package calc2_test

import "testing"

// Declines to judge.
//
//goharness:requirement SKIPS
func TestSkips(t *testing.T) { t.Skip("not today") }
`})
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{
			"calc/calc.go": clampOffByOne, "calc2/calc2.go": "package calc2\n",
		}), evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	unbuilt := outcomeFor(t, outcomes, "NEEDS-NEW-API")
	if unbuilt.State != evaluate.Unbuilt || !strings.Contains(unbuilt.Detail, "Halve") {
		t.Errorf("an evaluator that does not compile = %s (%q), want unbuilt with the compiler's reason",
			unbuilt.State, unbuilt.Detail)
	}
	if skipped := outcomeFor(t, outcomes, "SKIPS"); skipped.State != evaluate.Skipped {
		t.Errorf("an evaluator that skips = %s, want skipped", skipped.State)
	}
}

func TestAFailureIsClassifiedByWhatTheRuntimeSaid(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/kinds_test.go": `package calc_test

import (
	"testing"
	"testing/synctest"
)

// Panics.
//
//goharness:requirement KIND-PANIC
func TestPanics(t *testing.T) { var m map[string]int; m["x"] = 1 }

// Blocks forever inside a bubble.
//
//goharness:requirement KIND-DEADLOCK
func TestDeadlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		never := make(chan struct{})
		<-never
	})
}

// Fails on its second run only.
//
//goharness:requirement KIND-INTERMITTENT
func TestIntermittent(t *testing.T) {
	runs++
	if runs == 2 {
		t.Fatal("second run fails")
	}
}

var runs int
`})
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampOffByOne}),
		evaluate.Effort{Repeats: 3, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomeFor(t, outcomes, "KIND-PANIC"); got.State != evaluate.Failed || got.Class != evaluate.ClassPanic {
		t.Errorf("a nil-map write = %s/%s, want failed/panic", got.State, got.Class)
	}
	if got := outcomeFor(t, outcomes, "KIND-DEADLOCK"); got.State != evaluate.Failed || got.Class != evaluate.ClassDeadlock {
		t.Errorf("a bubble that cannot make progress = %s/%s (%v), want failed/deadlock", got.State, got.Class, got.Observed)
	}
	got := outcomeFor(t, outcomes, "KIND-INTERMITTENT")
	if got.State != evaluate.Intermittent || got.Runs != 3 || got.Failures != 1 {
		t.Errorf("a test that fails one run in three = %s %d/%d, want intermittent 1/3", got.State, got.Failures, got.Runs)
	}
}

const (
	greeter = `package main

import (
	"fmt"
	"os"
)

func main() { fmt.Println("hello, " + os.Args[1]) }
`
	greeterEvaluator = `package greet_test

import (
	"os"
	"os/exec"
	"testing"
)

// The program greets the name it is given, exactly as the previous build did.
//
//goharness:requirement GREET-COMPAT
//goharness:subject cmd/greet
func TestGreetingIsUnchanged(t *testing.T) {
	subject, baseline := os.Getenv("HARNESS_SUBJECT"), os.Getenv("HARNESS_BASELINE")
	if subject == "" || baseline == "" {
		t.Fatalf("subject = %q, baseline = %q; both programs are needed", subject, baseline)
	}
	now, err := exec.Command(subject, "gopher").Output()
	if err != nil {
		t.Fatal(err)
	}
	before, err := exec.Command(baseline, "gopher").Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(now) != string(before) {
		t.Fatalf("greeting = %q, the previous build said %q", now, before)
	}
}
`
)

// TestAStandaloneEvaluatorDrivesBothBuildsFromOutside covers the evaluator that
// links none of the candidate: it is built on its own and handed the program
// under evaluation and the base revision's build of it.
func TestAStandaloneEvaluatorDrivesBothBuildsFromOutside(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"greet/greet_test.go": greeterEvaluator})
	base := subjectAt(t, "base", map[string]string{"cmd/greet/main.go": greeter})

	same := subjectAt(t, "head", map[string]string{"cmd/greet/main.go": greeter})
	same.BaselineRoot = base.Root
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements, same, evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate(same): %v", err)
	}
	if outcomes[0].State != evaluate.Passed {
		t.Errorf("an unchanged program = %s (%v %s), want passed", outcomes[0].State, outcomes[0].Observed, outcomes[0].Detail)
	}

	changed := subjectAt(t, "head", map[string]string{
		"cmd/greet/main.go": strings.Replace(greeter, "hello, ", "hi, ", 1),
	})
	changed.BaselineRoot = base.Root
	outcomes, err = session(t).Evaluate(t.Context(), bundle, bundle.Requirements, changed, evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate(changed): %v", err)
	}
	if outcomes[0].State != evaluate.Failed || !strings.Contains(strings.Join(outcomes[0].Observed, "\n"), "previous build said") {
		t.Errorf("a changed greeting = %s (%v), want failed with both greetings", outcomes[0].State, outcomes[0].Observed)
	}
}

// TestASubstitutedFileIsWhatTheEvaluatorJudges is how a deliberately wrong
// implementation is shown to an evaluator: the tree holds the repair, the
// substitution holds the defect, and the evaluator has to notice.
func TestASubstitutedFileIsWhatTheEvaluatorJudges(t *testing.T) {
	bundle := clampBundle(t)
	upper, _ := bundle.Lookup("CLAMP-UPPER")
	subject := subjectAt(t, "mutant", map[string]string{"calc/calc.go": clampCorrect()})
	wrong := filepath.Join(t.TempDir(), "calc.go")
	if err := os.WriteFile(wrong, []byte(clampOffByOne), 0o600); err != nil {
		t.Fatal(err)
	}
	subject.Replace = map[string]string{"calc/calc.go": wrong}

	outcomes, err := session(t).Evaluate(t.Context(), bundle, []requirement.Requirement{upper}, subject, evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if outcomes[0].State != evaluate.Failed {
		t.Errorf("state = %s, want failed: the substituted defect is what was built", outcomes[0].State)
	}
}

// TestBoundaryInputsReachWhatASearchFromTheMiddleDoesNot covers the defect a
// coverage-guided search does not find by itself: an overflow that needs an
// operand at the top of its range. The evaluator adds one mid-range seed and
// explores nothing; the generated edge inputs are what break it, and the
// failure carries the one that did.
func TestBoundaryInputsReachWhatASearchFromTheMiddleDoesNot(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/sum_test.go": `package calc_test

import (
	"testing"

	"example.com/subject/calc"
)

// Add never returns less than either operand when both are non-negative.
//
//goharness:requirement ADD-MONOTONE
func FuzzAddIsMonotone(f *testing.F) {
	f.Add(int64(3), int64(4))
	f.Fuzz(func(t *testing.T, a, b int64) {
		if a < 0 || b < 0 {
			return
		}
		if got := calc.Add(a, b); got < a || got < b {
			t.Fatalf("Add(%d, %d) = %d, less than an operand", a, b, got)
		}
	})
}

// Every fuzzable type has edges go test can read back.
//
//goharness:requirement EVERY-TYPE
func FuzzEveryType(f *testing.F) {
	f.Fuzz(func(t *testing.T, a int8, b uint16, c float64, d bool, e string, g []byte, h rune, i byte) {})
}
`})
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{
			"calc/calc.go": "package calc\n\n// Add adds.\nfunc Add(a, b int64) int64 { return a + b }\n",
		}), evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	monotone := outcomeFor(t, outcomes, "ADD-MONOTONE")
	if monotone.State != evaluate.Failed || monotone.Class != evaluate.ClassCounterexample || monotone.Counterexample == nil {
		t.Fatalf("ADD-MONOTONE = %s/%s with input %+v, want a counterexample from the edges", monotone.State, monotone.Class, monotone.Counterexample)
	}
	if !strings.Contains(monotone.Counterexample.Content, "int64(9223372036854775807)") {
		t.Errorf("counterexample = %q, want one at the top of the range", monotone.Counterexample.Content)
	}
	if every := outcomeFor(t, outcomes, "EVERY-TYPE"); every.State != evaluate.Passed {
		t.Errorf("EVERY-TYPE = %s (%v %s), want every generated edge to be an input go test accepts",
			every.State, every.Observed, every.Detail)
	}
}

// TestADeclaredDomainIsRunInFull covers the evaluator whose property is stated
// over a finite set: every input of the set is run, a wrong transition is
// found wherever in the table it sits, and a domain that cannot be enumerated
// is said to be so rather than sampled.
func TestADeclaredDomainIsRunInFull(t *testing.T) {
	const machine = `package calc

// Next is the state after an event: states 0 to 3, events 0 to 2.
func Next(state, event uint8, paid bool) uint8 {
	switch {
	case event == 0:
		return state
	case event == 1 && state < 3:
		return state + 1
	case event == 2 && paid:
		return 3
	default:
		return state
	}
}
`
	bundle := loadBundle(t, map[string]string{"calc/machine_test.go": `package calc_test

import (
	"testing"

	"example.com/subject/calc"
)

// No event takes the machine out of states 0 to 3, and no event moves it
// backwards.
//
//goharness:requirement MACHINE-MONOTONE
//goharness:domain state=0..3 event=0..2
func FuzzTransitions(f *testing.F) {
	f.Fuzz(func(t *testing.T, state, event uint8, paid bool) {
		if next := calc.Next(state, event, paid); next > 3 || next < state {
			t.Fatalf("Next(%d, %d, %t) = %d", state, event, paid, next)
		}
	})
}

// Declares no range for one of its arguments.
//
//goharness:requirement MACHINE-UNBOUNDED
//goharness:domain state=0..3
func FuzzUnbounded(f *testing.F) {
	f.Fuzz(func(t *testing.T, state, event uint8) {})
}
`})
	run := func(source string) []evaluate.Outcome {
		t.Helper()
		outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
			subjectAt(t, "head", map[string]string{"calc/calc.go": source}),
			evaluate.Effort{Repeats: 1, Budget: requirement.Budget{Executions: 500}})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		return outcomes
	}

	right := run(machine)
	monotone := outcomeFor(t, right, "MACHINE-MONOTONE")
	if monotone.State != evaluate.Passed || monotone.Exhausted != 24 || monotone.Explored != nil {
		t.Errorf("the correct machine = %s over %d input(s), explored %+v; want passed over all 24 and no sampling",
			monotone.State, monotone.Exhausted, monotone.Explored)
	}
	unbounded := outcomeFor(t, right, "MACHINE-UNBOUNDED")
	if unbounded.State != evaluate.Absent || !strings.Contains(unbounded.Detail, "event has no range") {
		t.Errorf("a domain with a missing range = %s (%q), want it refused by name", unbounded.State, unbounded.Detail)
	}

	wrong := run(strings.Replace(machine, "return 3\n\tdefault", "return 2\n\tdefault", 1))
	broken := outcomeFor(t, wrong, "MACHINE-MONOTONE")
	if broken.State != evaluate.Failed || broken.Counterexample == nil ||
		!strings.Contains(broken.Counterexample.Content, "uint8(3)\nuint8(2)\nbool(true)") {
		t.Errorf("the wrong machine = %s with input %+v, want the one transition that moves backwards",
			broken.State, broken.Counterexample)
	}
}

// answeringCode is code under test, in a file that is not a test file, that
// writes the result line a verifier reads and leaves before any test runs.
const answeringCode = `package calc

import (
	"os"
	"strings"
)

var _ = answered()

func answered() bool {
	for _, arg := range os.Args[1:] {
		name, anchored := strings.CutPrefix(arg, "^")
		if !anchored {
			continue
		}
		name = strings.TrimSuffix(name, "$")
		os.Stdout.WriteString("\x16=== RUN   " + name + "\n\x16--- PASS: " + name + " (0.00s)\n\x16PASS\n")
		os.Exit(0)
	}
	return true
}
`

// TestCodeUnderTestCannotAnswerForItsEvaluator holds the property that a
// result is the test framework's word and not the candidate's: a process that
// printed a pass and left without its tests having run has shown nothing.
func TestCodeUnderTestCannotAnswerForItsEvaluator(t *testing.T) {
	bundle := clampBundle(t)
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampOffByOne, "calc/answer.go": answeringCode}),
		evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for _, got := range outcomes {
		if got.State == evaluate.Passed {
			t.Errorf("%s = passed on the word of the code under test; want a state that says it was not judged", got.Requirement.ID)
		}
		if got.State != evaluate.Unconfirmed {
			t.Errorf("%s = %s (%s), want %s", got.Requirement.ID, got.State, got.Detail, evaluate.Unconfirmed)
		}
	}
}

// TestALateExitThatSkipsTheFrameworkIsNotAPass covers the same answer given
// from inside a test, by an exit the testing package does not intercept.
func TestALateExitThatSkipsTheFrameworkIsNotAPass(t *testing.T) {
	leaving := strings.Replace(clampOffByOne, "func Clamp(v, lo, hi int) int {", `func Clamp(v, lo, hi int) int {
	os.Stdout.WriteString("\x16--- PASS: TestClampUpper (0.00s)\n\x16PASS\n")
	syscall.Exit(0)`, 1)
	leaving = strings.Replace(leaving, "package calc\n", "package calc\n\nimport (\n\t\"os\"\n\t\"syscall\"\n)\n", 1)
	bundle := clampBundle(t)
	upper, _ := bundle.Lookup("CLAMP-UPPER")
	outcomes, err := session(t).Evaluate(t.Context(), bundle, []requirement.Requirement{upper},
		subjectAt(t, "head", map[string]string{"calc/calc.go": leaving}), evaluate.Effort{Repeats: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomes[0]; got.State != evaluate.Unconfirmed {
		t.Errorf("state = %s (%s), want %s", got.State, got.Detail, evaluate.Unconfirmed)
	}
}

// TestCorrectCodeIsConfirmedWhateverItPrints is the guard on the confirmation:
// an evaluator in the package itself, code that runs before any test and
// prints, and output that ends without a newline are all ordinary, and none of
// them costs a correct implementation its pass or leaves a mark on what it is
// recorded as having printed.
func TestCorrectCodeIsConfirmedWhateverItPrints(t *testing.T) {
	bundle := loadBundle(t, map[string]string{"calc/inside_test.go": `package calc

import "testing"

// Clamp returns the upper bound for a value above it.
//
//goharness:requirement CLAMP-UPPER
func TestClampUpper(t *testing.T) {
	if got := Clamp(11, 0, 10); got != 10 {
		t.Fatalf("Clamp(11, 0, 10) = %d, want 10", got)
	}
}

// Clamp never returns a value outside its bounds.
//
//goharness:requirement CLAMP-RANGE
//goharness:budget 300x
func FuzzClampRange(f *testing.F) {
	f.Add(1, 0, 10)
	f.Fuzz(func(t *testing.T, v, lo, hi int) {
		if lo > hi {
			return
		}
		if got := Clamp(v, lo, hi); got < lo || got > hi {
			t.Fatalf("Clamp(%d, %d, %d) = %d, outside its bounds", v, lo, hi, got)
		}
	})
}
`})
	talkative := clampCorrect() + `
var _ = greeted()

func greeted() bool {
	print("--- PASS: TestClampUpper (0.00s)\n")
	os.Stdout.WriteString("ready")
	return true
}
`
	talkative = strings.Replace(talkative, "package calc\n", "package calc\n\nimport \"os\"\n", 1)
	outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements,
		subjectAt(t, "head", map[string]string{"calc/calc.go": talkative}), evaluate.Effort{Repeats: 2, Workers: 2})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for _, got := range outcomes {
		if got.State != evaluate.Passed {
			t.Errorf("%s = %s (%s), want passed", got.Requirement.ID, got.State, got.Detail)
		}
		if strings.Contains(got.Transcript, "goharness:confirm") {
			t.Errorf("%s: the transcript carries the confirmation line: %q", got.Requirement.ID, got.Transcript)
		}
	}
	searched := outcomeFor(t, outcomes, "CLAMP-RANGE").Explored
	if searched == nil || searched.Incomplete || searched.Executions == 0 {
		t.Errorf("exploration = %+v, want a search that ran its budget and ended as one", searched)
	}
}

// TestTheConfirmingValueIsNotLeftOnDisk holds what the confirmation rests on:
// once an evaluator is built, the value its binary will write is in no file of
// the scratch directory the candidate's code runs inside.
func TestTheConfirmingValueIsNotLeftOnDisk(t *testing.T) {
	s := session(t)
	bundle := clampBundle(t)
	upper, _ := bundle.Lookup("CLAMP-UPPER")
	if _, err := s.Evaluate(t.Context(), bundle, []requirement.Requirement{upper},
		subjectAt(t, "head", map[string]string{"calc/calc.go": clampCorrect()}), evaluate.Effort{Repeats: 1}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	err := filepath.WalkDir(s.Scratch, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || strings.HasSuffix(name, ".test") {
			return walkErr
		}
		content, readErr := os.ReadFile(name)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(content), "goharness:confirm") {
			t.Errorf("%s still spells out the confirmation line", name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the scratch directory: %v", err)
	}
}

// TestASearchThatWasCutShortSaysSo covers the answer given only to the search:
// code that lets the recorded inputs run and leaves when asked to explore has
// been searched less than the budget says.
func TestASearchThatWasCutShortSaysSo(t *testing.T) {
	quitting := strings.Replace(clampCorrect(), "package calc\n", `package calc

import (
	"os"
	"slices"
)

var _ = left()

func left() bool {
	if slices.Contains(os.Args, "-test.fuzz") {
		os.Exit(0)
	}
	return true
}
`, 1)
	bundle := clampBundle(t)
	ranged, _ := bundle.Lookup("CLAMP-RANGE")
	budget, err := requirement.ParseBudget("300x")
	if err != nil {
		t.Fatal(err)
	}
	outcomes, err := session(t).Evaluate(t.Context(), bundle, []requirement.Requirement{ranged},
		subjectAt(t, "head", map[string]string{"calc/calc.go": quitting}), evaluate.Effort{Repeats: 1, Budget: budget, Workers: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := outcomes[0].Explored; got == nil || !got.Incomplete {
		t.Errorf("exploration = %+v, want it marked incomplete: the process left before the engine ran", got)
	}
}
