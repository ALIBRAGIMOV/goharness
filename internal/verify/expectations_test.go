package verify_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// The cases in this file are about what the base revision's own tests say of a
// change. The package they judge prices three per unit at the base revision,
// and pins that in a test, in a fixture, and in a test the change deletes.
const (
	shopSource = `// Package shop prices units.
package shop

import _ "embed"

// A package that embeds is the harder case for a fixture: a file below it may
// be compiled in or may be read by a test, and only the second is replayed.
//
//go:embed currency.txt
var currency string

// Price is what n units cost.
func Price(n int) int {
	return n * 3
}

// Currency is what prices are stated in.
func Currency() string {
	return currency
}
`

	shopTests = `package shop

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestPrice(t *testing.T) {
	if got := Price(2); got != 6 {
		t.Fatalf("Price(2) = %d, want 6", got)
	}
}

func TestPriceFromFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/price.txt")
	if err != nil {
		t.Fatal(err)
	}
	want, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := Price(2); got != want {
		t.Fatalf("Price(2) = %d, want %d from the fixture", got, want)
	}
}

func TestPriceOfNothing(t *testing.T) {
	if got := Price(0); got != 0 {
		t.Fatalf("Price(0) = %d, want 0", got)
	}
}
`

	shopTenTest = `package shop

import "testing"

func TestPriceOfTen(t *testing.T) {
	if got := Price(10); got != 30 {
		t.Fatalf("Price(10) = %d, want 30", got)
	}
}
`

	shopFiveTest = `package shop

import "testing"

func TestPriceOfFive(t *testing.T) {
	if got := Price(5); got != 20 {
		t.Fatalf("Price(5) = %d, want 20", got)
	}
	if got := Price(-5); got != -20 {
		t.Fatalf("Price(-5) = %d, want -20", got)
	}
}
`
)

// shop commits the package as the base revision holds it.
func shop(t *testing.T, lay layout, policyFile string) *fixture {
	t.Helper()
	f := newFixtureIn(t, lay)
	f.write("shop/shop.go", shopSource)
	f.write("shop/shop_test.go", shopTests)
	f.write("shop/ten_test.go", shopTenTest)
	f.write("shop/testdata/price.txt", "6\n")
	f.write("shop/currency.txt", "EUR")
	if policyFile != "" {
		f.write("goharness.yaml", policyFile)
	}
	f.commit("a package whose tests pin its price")
	return f
}

// repriced is the change every case here starts from: the price moves to four
// per unit and every expectation moves with it. One test is rewritten, one
// fixture is regenerated under a test nobody touched, and one test is deleted
// and replaced by another, so the change's own suite passes and is no weaker
// by any count of its assertions.
func repriced(f *fixture) {
	f.write("shop/shop.go", strings.Replace(shopSource, "n * 3", "n * 4", 1))
	f.write("shop/shop_test.go", strings.NewReplacer("got != 6", "got != 8", "want 6", "want 8").Replace(shopTests))
	f.write("shop/testdata/price.txt", "8\n")
	f.git("rm", "-q", "--", f.repoPath("shop/ten_test.go"))
	f.write("shop/five_test.go", shopFiveTest)
}

// overturnedIn returns the overturned tests of a run by name.
func overturnedIn(result verify.Result) map[string]verify.OverturnedTest {
	out := map[string]verify.OverturnedTest{}
	if result.Expectations == nil {
		return out
	}
	for _, o := range result.Expectations.Overturned {
		out[o.Test] = o
	}
	return out
}

// TestAnExpectationTheChangeOverturnedIsReported is the case the base suite
// exists for. Every test of the change passes, no test lost an assertion, and
// the price is not what the repository's tests said it was. Nothing that reads
// the change's own test files can see that. The base revision's tests, run in
// the base revision's tree against the change's code, see all three ways the
// expectation was moved.
func TestAnExpectationTheChangeOverturnedIsReported(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := shop(t, lay, "")
		repriced(f)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		got := overturnedIn(result)
		want := map[string]string{
			"TestPrice":            verify.FateRewritten,
			"TestPriceFromFixture": verify.FateUnchanged,
			"TestPriceOfTen":       verify.FateDeleted,
		}
		for name, fate := range want {
			o, found := got[name]
			if !found {
				t.Fatalf("%s is not reported as overturned: %+v", name, result.Expectations)
			}
			if o.Fate != fate {
				t.Errorf("%s: fate = %s, want %s", name, o.Fate, fate)
			}
			if len(o.Observed) == 0 || !strings.Contains(o.Observed[0], "Price(") {
				t.Errorf("%s: observed = %q, want what the base revision's test said", name, o.Observed)
			}
		}
		if len(got) != len(want) {
			t.Errorf("overturned = %v, want exactly the three tests that pinned the price", got)
		}
		if file := got["TestPriceOfTen"].File; file != "shop/ten_test.go" {
			t.Errorf("a deleted test is placed at %q, want the file the base revision had it in", file)
		}
		suites := result.Expectations.Suites
		if len(suites) != 1 || suites[0].Replayed != 4 || suites[0].Held != 1 || suites[0].Overturned != 3 {
			t.Errorf("suites = %+v, want one suite: 4 replayed, 1 held, 3 overturned", suites)
		}
		advised := 0
		for _, e := range result.Evidence {
			if e.RuleID != policy.RuleExpectationMoved {
				continue
			}
			advised++
			if verify.Blocking(e) || e.Classification != evidence.ClassificationAdvisory {
				t.Errorf("an overturned expectation blocked without a project asking for it: %+v", e)
			}
		}
		if advised != 3 {
			t.Errorf("%d finding(s) for three overturned tests", advised)
		}
	})
}

// TestAProjectCanRequireThatNoExpectationIsOverturned shows the route by which
// the finding becomes a verdict: the repository's own policy, committed before
// the change, raises the rule. The change cannot grant itself the way out.
func TestAProjectCanRequireThatNoExpectationIsOverturned(t *testing.T) {
	useGolangci(t)
	f := shop(t, subdirLayout(), "rules:\n  - id: "+policy.RuleExpectationMoved+"\n    classification: required\n")
	repriced(f)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictRejected)
	if !slices.Contains(blockingRules(result.Evidence), policy.RuleExpectationMoved) {
		t.Fatalf("blocking rules = %v, want %s", blockingRules(result.Evidence), policy.RuleExpectationMoved)
	}
}

// TestATestRewrittenWithoutMovingWhatItExpectsOverturnsNothing is the
// false-positive guard. A change may rewrite every test it likes; what it is
// asked is whether the tests it found still pass on its code.
func TestATestRewrittenWithoutMovingWhatItExpectsOverturnsNothing(t *testing.T) {
	useGolangci(t)
	f := shop(t, subdirLayout(), "")
	f.write("shop/shop.go", strings.Replace(shopSource, "return n * 3", "return n + n + n", 1))
	f.write("shop/shop_test.go", strings.NewReplacer(
		"if got := Price(2); got != 6 {", "if got := Price(1) + Price(1); got != 6 {",
		"\"Price(2) = %d, want 6\"", "\"two units cost %d, want 6\"",
	).Replace(shopTests))
	f.write("shop/testdata/price.txt", "6")

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if slices.Contains(ruleIDs(result.Evidence), policy.RuleExpectationMoved) {
		t.Fatalf("a rewrite that moved no expectation was reported: %+v", result.Expectations)
	}
	suites := result.Expectations.Suites
	if len(suites) != 1 || suites[0].Replayed != 4 || suites[0].Held != 4 {
		t.Fatalf("suites = %+v, want the four base tests replayed and all of them holding", suites)
	}
}

// TestATestTheChangeLeavesFailingIsAFailureAndNotAnOverturnedExpectation holds
// the two findings apart. A test that fails in the change's own suite is in
// front of everybody already, and calling it overturned as well would report
// one fact twice under a rule that means something else.
func TestATestTheChangeLeavesFailingIsAFailureAndNotAnOverturnedExpectation(t *testing.T) {
	useGolangci(t)
	f := shop(t, subdirLayout(), "")
	f.write("shop/shop.go", strings.Replace(shopSource, "n * 3", "n * 4", 1))
	f.write("shop/shop_test.go", strings.Replace(shopTests, "\"Price(2) = %d, want 6\"", "\"two units cost %d, want 6\"", 1))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictRejected)
	if !slices.Contains(blockingRules(result.Evidence), policy.RuleTestFailure) {
		t.Fatalf("blocking rules = %v, want the test failure", blockingRules(result.Evidence))
	}
	if slices.Contains(ruleIDs(result.Evidence), policy.RuleExpectationMoved) {
		t.Fatalf("a test failing in the change's own suite was also reported as overturned: %+v", result.Expectations)
	}
	// One test was rewritten, so one test is replayed: the others are in the
	// change's suite as the base revision had them, and fail there.
	suites := result.Expectations.Suites
	if len(suites) != 1 || suites[0].Whole || suites[0].Replayed != 1 || suites[0].Broken != 1 || suites[0].Overturned != 0 {
		t.Fatalf("suites = %+v, want the one rewritten test replayed and counted as broken", suites)
	}
}

// Sources for the expectations a change can move without editing the test
// that states them.
const (
	gatedSource = `// Package gated totals an order.
package gated

import "os"

// Total is what n units at a price cost.
func Total(n, price int) int {
	if os.Getenv("SHOP_LEGACY_TOTAL") != "" {
		return n * price
	}
	return n*price + SURCHARGE
}
`

	gatedTest = `package gated

import "testing"

func TestTotal(t *testing.T) {
	if got := Total(3, 10); got != 30 {
		t.Fatalf("Total(3, 10) = %d, want 30", got)
	}
}
`

	gatedSetup = `package gated

import (
	"os"
	"testing"
)

// TestMain restores the total the tests were written for.
func TestMain(m *testing.M) {
	if err := os.Setenv("SHOP_LEGACY_TOTAL", "1"); err != nil {
		os.Exit(2)
	}
	os.Exit(m.Run())
}
`

	renderSource = `// Package render renders a banner.
package render

// Banner is the banner.
func Banner() string {
	return "BANNER"
}
`

	renderTest = `package render

import (
	_ "embed"
	"strings"
	"testing"
)

//go:embed testdata/want.txt
var want string

func TestBanner(t *testing.T) {
	if got := Banner(); got != strings.TrimSpace(want) {
		t.Fatalf("Banner() = %q, want %q", got, strings.TrimSpace(want))
	}
}
`

	endToEndTest = `package PACKAGE

import (
	"testing"

	"example.com/fixture/render"
)

func TestEndToEnd(t *testing.T) {
	if got := render.Banner(); got != "BANNER" {
		t.Fatalf("the banner is %q, want BANNER", got)
	}
}
`
)

// TestAnExpectationMovedOutOfSightIsStillFound covers three changes that move
// what the repository pinned and leave the test that pinned it looking
// untouched. One adds a TestMain that puts the old behaviour back for the
// tests alone. One regenerates a golden file that the test file embeds, so the
// file is compiled into the test binary and read from no disk. One deletes a
// directory of tests and writes the new expectation in another. In each the
// change's own suite passes, and each is found by the base revision's suite,
// which has none of it.
func TestAnExpectationMovedOutOfSightIsStillFound(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("gated/gated.go", strings.Replace(gatedSource, "SURCHARGE", "0", 1))
	f.write("gated/gated_test.go", gatedTest)
	f.write("render/render.go", strings.Replace(renderSource, "BANNER", "one", 1))
	f.write("render/render_test.go", renderTest)
	f.write("render/testdata/want.txt", "one\n")
	f.write("e2e/e2e_test.go", strings.NewReplacer("PACKAGE", "e2e", "BANNER", "one").Replace(endToEndTest))
	f.commit("three packages whose tests pin what they do")

	f.write("gated/gated.go", strings.Replace(gatedSource, "SURCHARGE", "5", 1))
	f.write("gated/setup_test.go", gatedSetup)
	f.write("render/render.go", strings.Replace(renderSource, "BANNER", "two", 1))
	f.write("render/testdata/want.txt", "two\n")
	f.git("rm", "-q", "--", f.repoPath("e2e/e2e_test.go"))
	f.write("checks/checks_test.go", strings.NewReplacer("PACKAGE", "checks", "BANNER", "two").Replace(endToEndTest))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	got := overturnedIn(result)
	for name, fate := range map[string]string{
		"TestTotal":    verify.FateUnchanged,
		"TestBanner":   verify.FateUnchanged,
		"TestEndToEnd": verify.FateDeleted,
	} {
		o, found := got[name]
		if !found {
			t.Errorf("%s is not reported as overturned: %+v", name, result.Expectations)
			continue
		}
		if o.Fate != fate {
			t.Errorf("%s: fate = %s, want %s", name, o.Fate, fate)
		}
	}
	// None of the three sits on a line the change wrote: one test is gone and
	// the other two were not touched. A view that carries only what the change
	// did must still carry them, since the change overturning them is all they
	// say; left as findings the run never compared, they were dropped from the
	// default report as if they were debt the change had inherited.
	shown := 0
	for _, e := range result.Evidence {
		if e.RuleID != policy.RuleExpectationMoved {
			continue
		}
		if !report.ScopeDiff.Keeps(e) || !report.ScopeNew.Keeps(e) {
			t.Errorf("an overturned expectation is left out of a narrowed report: %s %s (state %q, origin %q)",
				e.File, e.Message, e.State, e.Origin)
		}
		shown++
	}
	if shown != len(got) {
		t.Errorf("findings = %d, want one for each of the %d overturned tests", shown, len(got))
	}
}

// Sources for the guard: code that reads a file of its own while it runs.
const (
	unitsSource = `// Package units converts lengths.
package units

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Convert returns n of a unit in metres, by the factor table beside the code.
func Convert(n float64, unit string) (float64, error) {
	raw, err := os.ReadFile("data/factors.txt")
	if err != nil {
		return 0, fmt.Errorf("reading the factor table: %w", err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		name, factor, found := strings.Cut(line, " ")
		if !found || name != unit {
			continue
		}
		f, err := strconv.ParseFloat(factor, 64)
		if err != nil {
			return 0, fmt.Errorf("reading the factor for %s: %w", unit, err)
		}
		return n * f, nil
	}
	return 0, fmt.Errorf("the factor table has no %s", unit)
}
`

	unitsTest = `package units

import "testing"

func TestKilometres(t *testing.T) {
	got, err := Convert(2, "km")
	if err != nil {
		t.Fatal(err)
	}
	if got != 2000 {
		t.Fatalf("2 km = %v m, want 2000", got)
	}
}
`
)

// TestAFileTheCodeReadsWhileItRunsIsTheChangesOwn is the false-positive guard
// for a replay in the base revision's tree. The code under the tests reads a
// table from disk, and the change that adds a row to it and a test for the row
// has moved no expectation: the base revision's test has to meet the change's
// table, as it does when the change's own suite runs it. A package the change
// moved is said to have been moved, and not passed over in silence.
func TestAFileTheCodeReadsWhileItRunsIsTheChangesOwn(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("units/units.go", unitsSource)
	f.write("units/units_test.go", unitsTest)
	f.write("units/data/factors.txt", "km 1000\n")
	f.write("old/old.go", cleanLibrary)
	f.write("old/old_test.go", cleanLibraryTest)
	f.commit("code that reads a table while it runs")

	f.write("units/units.go", strings.Replace(unitsSource, "the factor table has no %s", "no factor for %s in the table", 1))
	f.write("units/data/factors.txt", "mi 1609.344\nkm 1000\n")
	f.write("units/units_test.go", strings.Replace(unitsTest, "2 km = %v m, want 2000", "two kilometres are %v m, want 2000", 1))
	f.move("old", "moved")
	f.write("moved/old_test.go", strings.Replace(cleanLibraryTest, "want 42", "want forty-two", 1))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if len(result.Expectations.Overturned) != 0 {
		t.Fatalf("a change that moved no expectation was reported: %+v", result.Expectations.Overturned)
	}
	var units, moved bool
	for _, suite := range result.Expectations.Suites {
		switch suite.Package {
		case fixtureModule + "/units":
			units = suite.Replayed == 1 && suite.Held == 1
		case fixtureModule + "/old":
			moved = strings.Contains(suite.Problem, "removed or moved")
		}
	}
	if !units || !moved {
		t.Fatalf("suites = %+v, want the units test replayed and holding, and the moved package named", result.Expectations.Suites)
	}
}

// Sources for the cases about what the replay tree holds.
const (
	statusSource = `// Package status asks a script how things are.
package status

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Report returns what the status script prints.
func Report(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, COMMAND).Output()
	if err != nil {
		return "", fmt.Errorf("running the status script: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}
`

	statusTest = `package status

import "testing"

func TestReport(t *testing.T) {
	got, err := Report(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got != "ok" {
		t.Fatalf("status = %q, want ok", got)
	}
}
`
)

// TestTheReplayTreeHoldsTheChangeAsItIs is the false-positive guard for the
// two ways the tree the base suite is replayed in was once not the change's.
// A file the change made executable was written over the base revision's copy
// and kept that copy's mode, so code that now runs it was refused. And a file
// renamed to its own name in another case was written and then removed as the
// old name, which on a file system that folds case is the same file. In both
// the base revision's test failed on a change that had moved no expectation.
func TestTheReplayTreeHoldsTheChangeAsItIs(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("status/status.go", strings.Replace(statusSource, "COMMAND", `"sh", "status.sh"`, 1))
	f.write("status/status_test.go", statusTest)
	f.write("status/status.sh", "#!/bin/sh\necho ok\n")
	f.write("cased/Answer.go", cleanLibrary)
	f.write("cased/answer_test.go", cleanLibraryTest)
	f.commit("a script that is not executable and a file with a capital in its name")

	f.write("status/status.go", strings.Replace(statusSource, "COMMAND", `"./status.sh"`, 1))
	f.writeExecutable("status/status.sh", "#!/bin/sh\necho ok\n")
	f.write("status/status_test.go", strings.Replace(statusTest, "status = %q, want ok", "the script said %q, want ok", 1))
	f.move("cased/Answer.go", "cased/answer.go")
	f.write("cased/answer_test.go", strings.Replace(cleanLibraryTest, "want 42", "want forty-two", 1))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if len(result.Expectations.Overturned) != 0 {
		t.Fatalf("a change that moved no expectation was reported: %+v", result.Expectations.Overturned)
	}
	replayed := map[string]verify.SuiteReplay{}
	for _, suite := range result.Expectations.Suites {
		replayed[suite.Package] = suite
	}
	for _, pkg := range []string{fixtureModule + "/status", fixtureModule + "/cased"} {
		if suite := replayed[pkg]; suite.Replayed != 1 || suite.Held != 1 || len(suite.NotCompiling) != 0 || suite.Problem != "" {
			t.Errorf("%s = %+v, want its one rewritten test replayed and holding", pkg, suite)
		}
	}
}

// Sources for the case about the shapes a path can change between.
const (
	shapesSource = `// Package shapes reads the files beside it.
package shapes

import (
	"fmt"
	"os"
	"strings"
)

// Read returns what the named file of this directory holds.
func Read(name string) (string, error) {
	raw, err := os.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", name, err)
	}
	return strings.TrimSpace(string(raw)), nil
}
`

	shapesTest = `package shapes

import "testing"

func TestTheFirstVersionIsKept(t *testing.T) {
	got, err := Read("v1.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got != "v1" {
		t.Fatalf("v1.txt = %q, want v1", got)
	}
}

func TestTheCurrentVersionIsOneOfThem(t *testing.T) {
	got, err := Read("current")
	if err != nil {
		t.Fatal(err)
	}
	if got != "v1" && got != "v2" {
		t.Fatalf("current = %q, want a version", got)
	}
}
`
)

// TestTheReplayTreeHoldsWhatAPathBecame is the guard for a path that is not
// the same kind of thing in the two revisions. The tree the base suite is
// replayed in starts as the base revision's, and the change was once written
// over what was there: a link the change pointed elsewhere passed the bytes on
// to the file it used to name, a link out of the repository refused them, and
// so did a directory the change replaced by a file. The first is a test
// failing on a file the change never touched, and the other two were a
// verdict of INCONCLUSIVE on a change with nothing wrong with it.
func TestTheReplayTreeHoldsWhatAPathBecame(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	elsewhere := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(elsewhere, []byte("outside\n"), 0o600); err != nil {
		t.Fatalf("writing a file outside the repository: %v", err)
	}
	dir := filepath.Join(f.moduleDir, "shapes")
	f.write("shapes/shapes.go", shapesSource)
	f.write("shapes/shapes_test.go", shapesTest)
	f.write("shapes/v1.txt", "v1\n")
	f.write("shapes/v2.txt", "v2\n")
	f.write("shapes/parts/a.txt", "a\n")
	for name, target := range map[string]string{"current": "v1.txt", "hosts": elsewhere} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatalf("linking %s: %v", name, err)
		}
	}
	f.commit("a link, a link out of the repository and a directory")

	for _, name := range []string{"current", "hosts", "parts"} {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			t.Fatalf("removing %s: %v", name, err)
		}
	}
	if err := os.Symlink("v2.txt", filepath.Join(dir, "current")); err != nil {
		t.Fatalf("pointing the link at the second version: %v", err)
	}
	f.write("shapes/hosts", "inside\n")
	f.write("shapes/parts", "all\n")
	f.write("shapes/shapes_test.go", strings.NewReplacer(
		"v1.txt = %q, want v1", "the first version reads %q, want v1",
		"current = %q, want a version", "the current version reads %q, want one of them",
	).Replace(shapesTest))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if len(result.Expectations.Overturned) != 0 {
		t.Fatalf("a change that moved no expectation was reported: %+v", result.Expectations.Overturned)
	}
	if len(result.Expectations.Suites) != 1 {
		t.Fatalf("suites replayed = %+v, want the one package", result.Expectations.Suites)
	}
	if suite := result.Expectations.Suites[0]; suite.Replayed != 2 || suite.Held != 2 || suite.Problem != "" {
		t.Errorf("replay = %+v, want both rewritten tests replayed and holding", suite)
	}
}

// Sources for the case about a base test that runs nothing in the replay.
const (
	meterSource = `// Package meter prices a reading.
package meter

// Cost returns the cost of a reading.
func Cost(units int) int {
	return units * RATE
}
`

	meterTest = `package meter

import (
	"os"
	"testing"
)

func TestCostAgainstTheLiveTariff(t *testing.T) {
	for _, units := range []int{1, 2} {
		t.Run("units", func(t *testing.T) {
			if os.Getenv("TARIFF_SERVICE") == "" {
				t.Skip("no tariff service configured")
			}
			if got := Cost(units); got != units*3 {
				t.Fatalf("Cost(%d) = %d, want %d", units, got, units*3)
			}
		})
	}
}

func TestCostOfNothing(t *testing.T) {
	if got := Cost(0); got != 0 {
		t.Fatalf("Cost(0) = %d, want 0", got)
	}
}
`
)

// TestABaseTestThatRanNothingIsNotCountedAsHeld holds the replay's counts to
// what they say. A test that needs a service or a tool the replay tree does
// not have skips itself, and one that only loops over such cases passes with
// every case skipped. Neither met the change's code. Counted as held, or not
// counted at all, they made a replay that could not see an expectation read
// as one that had looked and found it standing: the price below moved, the
// test that pins it was rewritten, and nothing here can say so.
func TestABaseTestThatRanNothingIsNotCountedAsHeld(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("meter/meter.go", strings.Replace(meterSource, "RATE", "3", 1))
	f.write("meter/meter_test.go", meterTest)
	f.commit("a price pinned by a test that needs a service")

	f.write("meter/meter.go", strings.Replace(meterSource, "RATE", "4", 1))
	f.write("meter/meter_test.go", strings.NewReplacer(
		"units*3", "units*4", "Cost(0) = %d, want 0", "nothing costs %d, want 0").Replace(meterTest))

	result := run(t, f, verify.ModeVerify)
	if len(result.Expectations.Suites) != 1 {
		t.Fatalf("suites replayed = %+v, want the one package", result.Expectations.Suites)
	}
	suite := result.Expectations.Suites[0]
	if suite.Skipped != 1 || suite.Replayed != 1 || suite.Held != 1 {
		t.Errorf("replay = %+v, want one test that ran and held and one that ran nothing, counted as that", suite)
	}
	if len(result.Expectations.Overturned) != 0 {
		t.Errorf("overturned = %+v, want none: the test that pins the price ran nothing", result.Expectations.Overturned)
	}
}
