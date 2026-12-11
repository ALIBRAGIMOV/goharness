package verify_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

const (
	unresolvableGoMod = "module example.com/fixture\n\ngo 1.26\n\nrequire example.com/absent v1.0.0\n"
	absentImporter    = "package lib\n\nimport \"example.com/absent/pkg\"\n\n" +
		"// Answer returns the absent module's answer.\nfunc Answer() int {\n\treturn pkg.Answer()\n}\n"
	inheritedDebt = `package lib

import "os"

// Forget removes a scratch file.
func Forget(path string) {
	os.Remove(path)
}
`
	addedDebt = `
// Drop removes a scratch file.
func Drop(path string) {
	os.Remove(path)
}
`
)

// unjudgeableBase is a repository whose base revision requires a module the
// machine cannot obtain, so no check can judge it, and whose change removes
// that requirement. The package also carries an unchecked error in a file the
// change never opens.
func unjudgeableBase(t *testing.T) *fixture {
	t.Helper()
	provisionSnapshot(t)
	f := newFixture(t)
	f.write("go.mod", unresolvableGoMod)
	f.write("lib/lib.go", absentImporter)
	f.write("lib/old.go", inheritedDebt)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.commit("a base revision nothing can resolve")
	t.Setenv("GOPROXY", "off")
	f.write("go.mod", "module "+fixtureModule+"\n\ngo 1.26\n")
	return f
}

// TestAnUnjudgeableBaseDoesNotBlameTheChangeForInheritedDebt holds the false
// rejection shut: a tool that cannot run at the base revision must not turn
// the findings in files the change never opened into the change's blockers.
func TestAnUnjudgeableBaseDoesNotBlameTheChangeForInheritedDebt(t *testing.T) {
	useGolangci(t)
	f := unjudgeableBase(t)
	f.write("lib/lib.go", cleanLibrary)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictInconclusive)
	if result.BaseCompared {
		t.Fatal("the base revision was compared; the fixture no longer makes it unjudgeable")
	}
	inherited := slices.IndexFunc(result.Evidence, func(e evidence.Evidence) bool {
		return e.RuleID == "GCL-errcheck" && e.File == "lib/old.go"
	})
	if inherited < 0 {
		t.Fatalf("no errcheck finding in lib/old.go: %v", ruleIDs(result.Evidence))
	}
	if row := result.Evidence[inherited]; row.State != evidence.StateUnattributed || verify.Blocking(row) {
		t.Errorf("the finding in the file the change never opened is %q, blocking %t, want unattributed and not blocking",
			row.State, verify.Blocking(row))
	}
	claim := claimFor(t, result, admission.DimReliability)
	if claim.State != admission.ClaimInconclusive || !slices.Contains(claim.MissingEvidence, admission.KindBaseComparison) {
		t.Errorf("reliability = %s missing %v, want INCONCLUSIVE on %s",
			claim.State, claim.MissingEvidence, admission.KindBaseComparison)
	}
	atBase := slices.ContainsFunc(result.Failures, func(f verify.CheckFailure) bool {
		return strings.HasPrefix(f.Reason, "at the base revision: ")
	})
	if !atBase {
		t.Errorf("failures = %+v, want the base revision's failure named as the base revision's", result.Failures)
	}
}

// TestAnUnjudgeableBaseStillRejectsWhatTheChangeWrote is the guard: losing the
// base loses nothing that is known without it.
func TestAnUnjudgeableBaseStillRejectsWhatTheChangeWrote(t *testing.T) {
	useGolangci(t)
	f := unjudgeableBase(t)
	f.write("lib/lib.go", strings.Replace(cleanLibrary, "package lib\n", "package lib\n\nimport \"os\"\n", 1)+addedDebt)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictRejected)
	written := slices.IndexFunc(result.Evidence, func(e evidence.Evidence) bool {
		return e.RuleID == "GCL-errcheck" && e.File == "lib/lib.go"
	})
	if written < 0 {
		t.Fatalf("no errcheck finding in lib/lib.go: %v", ruleIDs(result.Evidence))
	}
	if row := result.Evidence[written]; row.State != evidence.StateNew || !verify.Blocking(row) {
		t.Errorf("the finding on a line the change added is %q, blocking %t, want new and blocking",
			row.State, verify.Blocking(row))
	}
}
