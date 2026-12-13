package verify_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

const (
	watchedSource = `// Package watched holds a predicate its test pins on both sides.
package watched

// Positive reports whether x is above zero.
func Positive(x int) bool {
	return x > 0
}
`
	watchedTest = `package watched

import "testing"

func TestPositive(t *testing.T) {
	if !Positive(1) {
		t.Error("Positive(1) = false, want true")
	}
	if Positive(-1) {
		t.Error("Positive(-1) = true, want false")
	}
}
`
	blindSource = `// Package blind holds a clamp its test reads only at the limit.
package blind

// Clamp holds x at ten.
func Clamp(x int) int {
	if x > 10 {
		return 10
	}
	return x
}
`
	blindTest = `package blind

import "testing"

func TestClamp(t *testing.T) {
	if got := Clamp(10); got != 10 {
		t.Errorf("Clamp(10) = %d, want 10", got)
	}
}
`
)

// TestMutationNamesThePackageNoTestWatches holds the depth of the mutation
// evidence: one kill admits the change, and the report still has to say that
// the kill happened in one package while the other's tests noticed nothing.
func TestMutationNamesThePackageNoTestWatches(t *testing.T) {
	useGolangci(t)
	f := newFixture(t)
	f.write("watched/watched.go", watchedSource)
	f.write("watched/watched_test.go", watchedTest)
	f.write("blind/blind.go", blindSource)
	f.write("blind/blind_test.go", blindTest)
	f.commit("two packages, one test that watches and one that does not")
	f.write("watched/watched.go", watchedSource+"\n// Negative reports whether x is below zero.\nfunc Negative(x int) bool {\n\treturn x < 0\n}\n")
	f.write("watched/watched_test.go", watchedTest+
		"\nfunc TestNegative(t *testing.T) {\n\tif !Negative(-1) || Negative(1) {\n\t\tt.Error(\"Negative(-1), Negative(1) = wrong sides, want true, false\")\n\t}\n}\n")
	f.write("blind/blind.go", blindSource+"\n// Floor holds x at zero.\nfunc Floor(x int) int {\n\tif x < 0 {\n\t\treturn 0\n\t}\n\treturn x\n}\n")
	f.write("blind/blind_test.go", blindTest+
		"\nfunc TestFloor(t *testing.T) {\n\tif got := Floor(0); got != 0 {\n\t\tt.Errorf(\"Floor(0) = %d, want 0\", got)\n\t}\n}\n")
	f.commit("add a function and a test to each")

	result := run(t, f, verify.ModeVerify)
	claim := claimFor(t, result, admission.DimTestEffectiveness)
	if claim.State != admission.ClaimPass {
		t.Fatalf("test-effectiveness = %s (%s), want PASS: a test killed a mutant", claim.State, claim.Reason)
	}
	m := result.Mutation
	if m == nil || m.Packages != 2 || m.PackagesNoticed != 1 {
		t.Fatalf("mutation coverage = %+v, want a test noticing a mutant in one package of two", m)
	}
	unnoticed := slices.IndexFunc(result.Evidence, func(e evidence.Evidence) bool {
		return e.RuleID == policy.RuleMutantUnnoticed
	})
	if unnoticed < 0 {
		t.Fatalf("no %s finding for the package whose tests noticed nothing: %v",
			policy.RuleMutantUnnoticed, ruleIDs(result.Evidence))
	}
	if row := result.Evidence[unnoticed]; row.File != "blind/blind.go" || verify.Blocking(row) {
		t.Errorf("%s sits in %s, blocking %t, want an advisory row in blind/blind.go",
			policy.RuleMutantUnnoticed, row.File, verify.Blocking(row))
	}
}

const (
	visitLibrary = `package lib

import "os"

// Recorder is told about each visit.
type Recorder interface {
	Record(name string)
}

// Size reports the length of a file and whether it could be read.
func Size(name string) (int, bool) {
	data, err := os.ReadFile(name)
	if err != nil {
		return 0, false
	}
	return len(data), true
}

// Visit records one visit and reports the length of the name.
func Visit(r Recorder, name string) int {
	r.Record(name)
	return len(name)
}
`
	visitLibraryTest = `package lib

import (
	"os"
	"path/filepath"
	"testing"
)

type countingRecorder struct{ calls int }

func (c *countingRecorder) Record(string) { c.calls++ }

func TestSize(t *testing.T) {
	name := filepath.Join(t.TempDir(), "three")
	if err := os.WriteFile(name, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if size, ok := Size(name); size != 3 || !ok {
		t.Fatalf("Size = %d, %t; want 3, true", size, ok)
	}
}

func TestVisit(t *testing.T) {
	if got := Visit(&countingRecorder{}, "home"); got != 4 {
		t.Fatalf("Visit = %d, want 4", got)
	}
}
`
)

// TestADeepRunOffersEveryMutantAndCountsEachOnce is the exhaustive path: every
// mutant is run, the boundary faults among them, each lands in exactly one
// count, and what survived is reported as advice under the rule that says
// which kind of gap it is.
func TestADeepRunOffersEveryMutantAndCountsEachOnce(t *testing.T) {
	useGolangci(t)
	f := newFixture(t)
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.commit("initial")
	f.write("lib/visit.go", visitLibrary)
	f.write("lib/visit_test.go", visitLibraryTest)

	result := runBehaviour(t, f, verify.Behaviour{Depth: verify.DepthDeep})
	requireVerdict(t, result, admission.VerdictAdmitted)
	m := result.Mutation
	if m == nil || !m.Exhaustive || !m.Required {
		t.Fatalf("mutation = %+v, want an exhaustive, required run", m)
	}
	if m.Mutants != m.Candidates || m.NotRun != 0 {
		t.Errorf("selected %d of %d with %d not run, want every mutant selected and run", m.Mutants, m.Candidates, m.NotRun)
	}
	if got := m.Ran + m.Unbuilt + m.TimedOut + m.NotRun; got != m.Mutants {
		t.Errorf("ran %d + unbuilt %d + timed out %d + not run %d = %d, want the %d selected",
			m.Ran, m.Unbuilt, m.TimedOut, m.NotRun, got, m.Mutants)
	}
	if m.Killed == 0 || m.Survived == 0 || m.Killed+m.Survived != m.Ran {
		t.Errorf("killed %d, survived %d of %d run; want some of each and nothing else", m.Killed, m.Survived, m.Ran)
	}
	var fault, logic bool
	for _, e := range result.Evidence {
		switch {
		case e.RuleID == policy.RuleFaultUnobserved && strings.Contains(e.Message, "r.Record performed twice"):
			fault = true
		case e.RuleID == policy.RuleMutantSurvived:
			logic = true
		}
		if (e.RuleID == policy.RuleFaultUnobserved || e.RuleID == policy.RuleMutantSurvived) && verify.Blocking(e) {
			t.Errorf("%s blocks; a surviving mutant beside a kill is advice", e.RuleID)
		}
	}
	if !fault {
		t.Errorf("no %s for the duplicated Record: no test counts the calls", policy.RuleFaultUnobserved)
	}
	if !logic {
		t.Errorf("no %s for the error branch no test takes", policy.RuleMutantSurvived)
	}
}

// TestAMutantOfCodeWhoseTestsAlreadyFailIsNotAKill covers the change whose own
// test fails as it stands. Every mutant of such code "fails the tests", and
// none of those failures says a test noticed anything: the count of kills has
// to stay at zero, and the report has to say why no mutant was judged. It holds
// at both depths: the deep run learns the suite is red from its own unmutated
// run, and the first-kill path from the test evidence the run already has.
func TestAMutantOfCodeWhoseTestsAlreadyFailIsNotAKill(t *testing.T) {
	for _, depth := range []verify.Depth{verify.DepthDeep, verify.DepthStandard} {
		t.Run(string(depth), func(t *testing.T) {
			useGolangci(t)
			f := newFixture(t)
			f.write("lib/lib.go", cleanLibrary)
			f.write("lib/lib_test.go", cleanLibraryTest)
			f.commit("initial")
			f.write("watched/watched.go", watchedSource)
			f.write("watched/watched_test.go", strings.Replace(watchedTest, "if !Positive(1) {", "if Positive(1) {", 1))

			result := runBehaviour(t, f, verify.Behaviour{Depth: depth})
			requireVerdict(t, result, admission.VerdictRejected)
			m := result.Mutation
			if m == nil || m.Mutants == 0 {
				t.Fatalf("mutation = %+v, want mutants of the new predicate", m)
			}
			if m.Killed != 0 || m.Ran != 0 || m.NotRun != m.Mutants {
				t.Errorf("killed %d, ran %d, not run %d of %d; want none judged against tests that fail without them",
					m.Killed, m.Ran, m.NotRun, m.Mutants)
			}
			var said bool
			for _, u := range result.Unproducible {
				said = said || strings.Contains(u.Reason, "fail on the change as it stands")
			}
			if !said {
				t.Errorf("unproducible = %+v, want the reason no mutant was judged", result.Unproducible)
			}
		})
	}
}

// TestACodeOnlyChangeIsProbedAndNeverBlockedByTheProbe covers the change that
// edits code and no test. It used to get no mutation run at all; it now gets
// one whose findings are advice and whose silence is not a gap.
func TestACodeOnlyChangeIsProbedAndNeverBlockedByTheProbe(t *testing.T) {
	useGolangci(t)
	f := newFixture(t)
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.commit("initial")
	f.write("lib/sign.go", "package lib\n\n// Negative reports whether n is below zero.\nfunc Negative(n int) bool {\n\treturn n < 0\n}\n")

	result := runBehaviour(t, f, verify.Behaviour{})
	requireVerdict(t, result, admission.VerdictAdmitted)
	m := result.Mutation
	if m == nil || m.Required || m.Mutants == 0 || m.Killed != 0 {
		t.Fatalf("mutation = %+v, want a probe that ran and killed nothing", m)
	}
	if rules := ruleIDs(result.Evidence); !slices.Contains(rules, policy.RuleMutantUnnoticed) {
		t.Errorf("rules = %v, want %s as advice: no test sees the new function", rules, policy.RuleMutantUnnoticed)
	}
	if rules := blockingRules(result.Evidence); len(rules) != 0 {
		t.Errorf("blocking rules = %v, want none: the probe holds nothing to account", rules)
	}

	quick := runBehaviour(t, f, verify.Behaviour{Depth: verify.DepthQuick})
	if quick.Mutation != nil {
		t.Errorf("a quick run probed anyway: %+v", quick.Mutation)
	}
}
