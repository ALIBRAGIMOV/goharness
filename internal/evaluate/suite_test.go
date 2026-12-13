package evaluate_test

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
)

// The suite cases judge one package at two revisions. The earlier revision
// prices three per unit, pins that in a test and in a fixture, and keeps a
// helper the later revision renames.
const (
	priceThree = `package shop

// Price is what n units cost.
func Price(n int) int {
	return n * 3
}

// Legacy is the name the later revision drops.
func Legacy() int {
	return 1
}
`
	priceFour = `package shop

// Price is what n units cost.
func Price(n int) int {
	return n * 4
}

// Current replaces Legacy.
func Current() int {
	return 1
}
`
	priceTestsThree = `package shop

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

func TestLegacy(t *testing.T) {
	if legacyValue() != 1 {
		t.Fatal("Legacy() != 1")
	}
}

func legacyValue() int { return Legacy() }
`
)

// earlierFiles is the package as the earlier revision holds it.
func earlierFiles() map[string]string {
	return map[string]string{
		"shop/shop.go":            priceThree,
		"shop/shop_test.go":       priceTestsThree,
		"shop/testdata/price.txt": "6\n",
	}
}

// suiteIn writes a tree and returns the shop package's suite in it.
func suiteIn(t *testing.T, label string, files map[string]string) evaluate.Suite {
	t.Helper()
	subject := subjectAt(t, label, files)
	return evaluate.Suite{Dir: "shop", Root: subject.Root, Files: subject.Files}
}

// against returns the earlier tree with some of its files as another revision
// has them: the tree a suite is replayed in. An empty content takes a file
// away.
func against(earlier, later map[string]string) map[string]string {
	out := maps.Clone(earlier)
	for name, content := range later {
		if content == "" {
			delete(out, name)
			continue
		}
		out[name] = content
	}
	return out
}

// TestTheTestsOfOneRevisionJudgeTheCodeOfTheNext is the reason a suite exists.
// The later revision changed what Price returns and moved every expectation
// with it, so its own tests pass. The earlier revision's tests, beside the
// earlier fixture, are the only ones that can say the behaviour moved.
func TestTheTestsOfOneRevisionJudgeTheCodeOfTheNext(t *testing.T) {
	base := suiteIn(t, "base", earlierFiles())
	replay := suiteIn(t, "replay", against(earlierFiles(), map[string]string{"shop/shop.go": priceFour}))
	s := session(t)

	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil {
		t.Fatalf("BuildSuite: %v", err)
	}
	if built.Problem != "" {
		t.Fatalf("the earlier suite did not build against the later code: %s", built.Problem)
	}
	if !slices.Equal(built.Dropped, []string{"TestLegacy"}) {
		t.Errorf("dropped = %v, want the one test that uses the name the later revision removed", built.Dropped)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if !slices.Equal(run.Failed, []string{"TestPrice", "TestPriceFromFixture"}) {
		t.Errorf("failed = %v, want the two tests that pin the price, one in code and one in a fixture", run.Failed)
	}
	if !slices.Equal(run.Passed, []string{"TestPriceOfNothing"}) || run.Incomplete {
		t.Errorf("passed = %v, incomplete = %t; want the one test the change leaves true, and a finished run",
			run.Passed, run.Incomplete)
	}

	own, err := s.BuildSuite(t.Context(), base, "base")
	if err != nil || own.Problem != "" || len(own.Dropped) != 0 {
		t.Fatalf("the earlier suite against its own code: %+v, %v", own, err)
	}
	for _, name := range run.Failed {
		before, err := s.Repeat(t.Context(), own, base, name, 3, time.Minute)
		if err != nil {
			t.Fatalf("Repeat(%s) at the earlier revision: %v", name, err)
		}
		after, err := s.Repeat(t.Context(), built, replay, name, 3, time.Minute)
		if err != nil {
			t.Fatalf("Repeat(%s) against the later code: %v", name, err)
		}
		if before.State != evaluate.Passed || before.Runs != 3 {
			t.Errorf("%s at the earlier revision = %s over %d run(s), want passed over 3", name, before.State, before.Runs)
		}
		if after.State != evaluate.Failed || after.Failures != 3 {
			t.Errorf("%s against the later code = %s, %d failure(s), want failed 3 times", name, after.State, after.Failures)
		}
		if len(after.Observed) == 0 || !strings.Contains(after.Observed[0], "Price(2) = 8, want 6") {
			t.Errorf("%s observed %q, want the earlier test's own words", name, after.Observed)
		}
	}
}

// TestASuiteThatStillHoldsPasses is the guard: a later revision that changes
// nothing the earlier tests pin is answered by a suite in which nothing fails.
func TestASuiteThatStillHoldsPasses(t *testing.T) {
	replay := suiteIn(t, "replay", against(earlierFiles(), map[string]string{
		"shop/shop.go": strings.Replace(priceThree, "return n * 3", "return n + n + n", 1),
	}))
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" || len(built.Dropped) != 0 {
		t.Fatalf("BuildSuite = %+v, %v; want a suite with nothing left out", built, err)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if len(run.Failed) != 0 || len(run.Passed) != 4 || run.Incomplete {
		t.Fatalf("run = %+v, want four tests passing and none failing", run)
	}
}

// TestATestThatEndsTheProcessIsTheOneNamed covers the suite one of whose tests
// now reaches code that exits. The tests after it never ran in that process,
// and a result read from it alone would report them as neither passing nor
// failing. With tests that run in parallel the one that ended the process is
// not the one that started last, and blaming that one restarts the suite
// without an innocent test and with the guilty one still in it.
func TestATestThatEndsTheProcessIsTheOneNamed(t *testing.T) {
	const tests = `package shop

import "testing"

func TestFirst(t *testing.T) {
	t.Parallel()
	if Price(1) != 3 {
		t.Fatal("Price(1) != 3")
	}
}

func TestSecond(t *testing.T) {
	t.Parallel()
	if Price(2) != 6 {
		t.Fatal("Price(2) != 6")
	}
}

func TestThird(t *testing.T) {
	if Price(3) != 9 {
		t.Fatal("Price(3) != 9")
	}
}

func TestFourth(t *testing.T) {
	t.Parallel()
	if Price(4) != 12 {
		t.Fatal("Price(4) != 12")
	}
}
`
	const exits = `package shop

import "os"

// Price is what n units cost, and for one unit it ends the process.
func Price(n int) int {
	if n == 1 {
		os.Exit(3)
	}
	if n == 3 {
		return 0
	}
	return n * 3
}
`
	replay := suiteIn(t, "replay", map[string]string{"shop/shop.go": exits, "shop/shop_test.go": tests})
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" {
		t.Fatalf("BuildSuite = %+v, %v", built, err)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	failed, passed := slices.Sorted(slices.Values(run.Failed)), slices.Sorted(slices.Values(run.Passed))
	if !slices.Equal(failed, []string{"TestFirst", "TestThird"}) || !slices.Equal(passed, []string{"TestFourth", "TestSecond"}) {
		t.Fatalf("failed = %v, passed = %v; want the test that exits and the one that is wrong failing, "+
			"and the two beside them passing", failed, passed)
	}
	if run.Incomplete {
		t.Fatalf("the run was reported incomplete: %s", run.Reason)
	}
}

// TestASuiteIsNotRebuiltAroundWhatEveryTestStartsFrom holds the limit of
// leaving things out. A suite whose TestMain no longer compiles, or whose
// state is set up by a call that no longer compiles, has lost what every one
// of its tests starts from, and a version without it would be other tests.
func TestASuiteIsNotRebuiltAroundWhatEveryTestStartsFrom(t *testing.T) {
	const priceTest = `
func TestPrice(t *testing.T) {
	if got := Price(2); got != 6 {
		t.Fatalf("Price(2) = %d, want 6", got)
	}
}
`
	cases := map[string]string{
		"TestMain": "package shop\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n" +
			"func TestMain(m *testing.M) {\n\tif Legacy() != 1 {\n\t\tos.Exit(1)\n\t}\n\tos.Exit(m.Run())\n}\n" + priceTest,
		"a variable set by a call": "package shop\n\nimport \"testing\"\n\nvar scale = Legacy()\n" + priceTest,
		"a variable kept for its effect": "package shop\n\nimport \"testing\"\n\nvar _ = register(Legacy)\n\n" +
			"func register(func() int) bool { return true }\n" + priceTest,
	}
	for name, tests := range cases {
		t.Run(name, func(t *testing.T) {
			replay := suiteIn(t, "replay", map[string]string{"shop/shop.go": priceFour, "shop/shop_test.go": tests})
			built, err := session(t).BuildSuite(t.Context(), replay, "change")
			if err != nil {
				t.Fatalf("BuildSuite: %v", err)
			}
			if built.Problem == "" || !strings.Contains(built.Problem, "Legacy") {
				t.Fatalf("a suite whose setup does not compile was built anyway: %+v", built)
			}
		})
	}
}

// TestATestThatWouldMeanSomethingElseIsLeftOutAndNamed covers the two ways a
// suite with one declaration taken out went on compiling and asked a different
// question. A method the compiler rejected was removed alone, and the test that
// formatted its type printed the type's default form and failed on code that
// had not changed. A helper the later revision moved into its own code, and
// weakened, was removed from the test files as a duplicate, and the tests that
// called it compiled against the weakened one and passed on code that had.
// Both are now left out with everything that mentions them, and named.
func TestATestThatWouldMeanSomethingElseIsLeftOutAndNamed(t *testing.T) {
	const tests = `package shop

import (
	"fmt"
	"testing"
)

type money int

func (m money) String() string { return fmt.Sprintf("%d units, legacy %d", int(m), Legacy()) }

func TestFormat(t *testing.T) {
	if got := fmt.Sprint(money(Price(2))); got != "6 units, legacy 1" {
		t.Fatalf("got %q", got)
	}
}

func assertEqual(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("got %d, want %d", got, want)
	}
}

func TestThroughHelper(t *testing.T) {
	assertEqual(t, Price(2), 6)
}

func TestPlain(t *testing.T) {
	if Price(0) != 0 {
		t.Fatal("Price(0) != 0")
	}
}
`
	const movedHelper = `package shop

import "testing"

// Price is what n units cost.
func Price(n int) int { return n * 4 }

// Current replaces Legacy.
func Current() int { return 1 }

// assertEqual was moved out of the tests and no longer compares.
func assertEqual(t *testing.T, got, want int) { t.Helper() }
`
	replay := suiteIn(t, "replay", map[string]string{"shop/shop.go": movedHelper, "shop/shop_test.go": tests})
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" {
		t.Fatalf("BuildSuite = %+v, %v", built, err)
	}
	if !slices.Equal(built.Dropped, []string{"TestFormat", "TestThroughHelper"}) {
		t.Fatalf("dropped = %v, want the test of the type that lost its method and the test that called "+
			"the helper the code now declares", built.Dropped)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if !slices.Equal(run.Passed, []string{"TestPlain"}) || len(run.Failed) != 0 {
		t.Fatalf("passed = %v, failed = %v; want the one test nothing touched and no other answer", run.Passed, run.Failed)
	}
}

// TestAnImportStaysWhileSomethingStillUsesIt covers the import whose package
// name is not the last element of its path. Read off the path, it looked
// unused the moment one test was taken out of the file, was deleted, and took
// every other test of the file with it in the next build.
func TestAnImportStaysWhileSomethingStillUsesIt(t *testing.T) {
	const tests = `package shop

import (
	"testing"

	"example.com/subject/rates/v2"
)

func TestRate(t *testing.T) {
	if rates.Standard() != 3 {
		t.Fatal("the standard rate is not 3")
	}
}

func TestLegacyRate(t *testing.T) {
	if rates.Standard() != 3*Legacy() {
		t.Fatal("the standard rate is not three legacy units")
	}
}
`
	replay := suiteIn(t, "replay", map[string]string{
		"shop/shop.go": priceFour, "shop/shop_test.go": tests,
		"rates/v2/rates.go": "// Package rates holds rates.\npackage rates\n\n// Standard is the standard rate.\nfunc Standard() int { return 3 }\n",
	})
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" {
		t.Fatalf("BuildSuite = %+v, %v", built, err)
	}
	if !slices.Equal(built.Dropped, []string{"TestLegacyRate"}) {
		t.Fatalf("dropped = %v, want only the test that uses the removed name", built.Dropped)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if !slices.Equal(run.Passed, []string{"TestRate"}) {
		t.Fatalf("passed = %v, want the test that still uses the import", run.Passed)
	}
}

// TestNoTreeIsWrittenByASuite holds the property the rest of the harness
// relies on: the tree is read and not changed, whatever had to be left out to
// make the suite build.
func TestNoTreeIsWrittenByASuite(t *testing.T) {
	replay := suiteIn(t, "replay", against(earlierFiles(), map[string]string{"shop/shop.go": priceFour}))
	before := listing(t, replay.Root)
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" || len(built.Dropped) == 0 {
		t.Fatalf("BuildSuite = %+v, %v; want a suite that had something left out", built, err)
	}
	if _, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute); err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if now := listing(t, replay.Root); now != before {
		t.Errorf("the tree changed:\nbefore:\n%s\nafter:\n%s", before, now)
	}
}

// listing names every file below a directory with its content, which is
// enough to see a file added, removed or rewritten.
func listing(t *testing.T, root string) string {
	t.Helper()
	var out strings.Builder
	err := fs.WalkDir(os.DirFS(root), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := fs.ReadFile(os.DirFS(root), name)
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "%s %x\n", name, sha256.Sum256(content))
		return nil
	})
	if err != nil {
		t.Fatalf("listing %s: %v", root, err)
	}
	return out.String()
}

// TestALocalOfTheSameNameIsNotAMention covers the precision of leaving out. A
// package-level variable that no longer compiles goes with everything that
// refers to it. A test with a local variable of the same name refers to its
// own, and leaving it out too named a test as not compiling that compiled and
// would have failed.
func TestALocalOfTheSameNameIsNotAMention(t *testing.T) {
	const helperless = `package shop

import "testing"

const want = 6

func helper() int { return Legacy() }

func TestOrigin(t *testing.T) {
	if Price(2) != helper()*want {
		t.Fatal("Price(2) is not what the helper says")
	}
}

func TestSum(t *testing.T) {
	helper := func() int { return 6 }
	if got := Price(2); got != helper() {
		t.Fatalf("Price(2) = %d, want %d", got, helper())
	}
}
`
	replay := suiteIn(t, "replay", map[string]string{"shop/shop.go": priceFour, "shop/shop_test.go": helperless})
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" {
		t.Fatalf("BuildSuite = %+v, %v", built, err)
	}
	if !slices.Equal(built.Dropped, []string{"TestOrigin"}) {
		t.Fatalf("dropped = %v, want only the test that calls the package's helper", built.Dropped)
	}
	run, err := s.RunSuite(t.Context(), built, replay, nil, time.Minute)
	if err != nil {
		t.Fatalf("RunSuite: %v", err)
	}
	if !slices.Equal(run.Failed, []string{"TestSum"}) {
		t.Fatalf("failed = %v, want the test with a helper of its own meeting the later price", run.Failed)
	}
}

// TestASuiteStoppedByItsBoundSaysSoAndOneWithoutABoundRunsToItsEnd holds the
// two ways a suite's time is limited apart. Under a bound of its own, a suite
// that is still running when the bound passes is stopped, and says it was:
// how far it had got depends on the machine and the moment, so what it had
// seen by then is nothing a second run would repeat. With no bound of its
// own, it runs to its end and the caller's deadline is the only limit, which
// is how every other check in a run is limited.
func TestASuiteStoppedByItsBoundSaysSoAndOneWithoutABoundRunsToItsEnd(t *testing.T) {
	const tests = `package shop

import (
	"testing"
	"time"
)

func TestQuick(t *testing.T) {
	if Price(1) == 0 {
		t.Fatal("no price")
	}
}

func TestSlow(t *testing.T) {
	time.Sleep(3 * time.Second)
}
`
	replay := suiteIn(t, "replay", map[string]string{"shop/shop.go": priceFour, "shop/shop_test.go": tests})
	s := session(t)
	built, err := s.BuildSuite(t.Context(), replay, "change")
	if err != nil || built.Problem != "" {
		t.Fatalf("BuildSuite = %+v, %v", built, err)
	}

	stopped, err := s.RunSuite(t.Context(), built, replay, nil, time.Second)
	if err != nil {
		t.Fatalf("RunSuite under a bound: %v", err)
	}
	if !stopped.Stopped || !stopped.Incomplete || !strings.Contains(stopped.Reason, "did not finish within") {
		t.Errorf("a suite cut by its bound = %+v, want it marked as stopped, with the reason", stopped)
	}

	whole, err := s.RunSuite(t.Context(), built, replay, nil, 0)
	if err != nil {
		t.Fatalf("RunSuite without a bound: %v", err)
	}
	if whole.Stopped || whole.Incomplete || !slices.Equal(whole.Passed, []string{"TestQuick", "TestSlow"}) {
		t.Errorf("a suite with no bound of its own = %+v, want both tests run to the end", whole)
	}
}
