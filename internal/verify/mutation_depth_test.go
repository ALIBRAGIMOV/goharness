package verify_test

import (
	"slices"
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
