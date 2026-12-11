package verify_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// unfinishedTask is a repository whose base revision states a requirement the
// code does not meet yet: the contract names TestAnswer, and Answer returns the
// wrong constant. It is how a task is handed over with done written down.
func unfinishedTask(t *testing.T, lay layout) *fixture {
	t.Helper()
	f := newFixtureIn(t, lay)
	f.write("lib/lib.go", strings.Replace(cleanLibrary, "return 42", "return 41", 1))
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.write("goharness.task.yaml", "goal: Answer returns 42\nacceptance:\n  - lib TestAnswer\n")
	f.commit("a requirement, and code that does not meet it yet")
	return f
}

// TestAcceptanceTestsThatPassAdmitTheChange is the guard for the bypass below:
// the change that does the work the contract names is admitted.
func TestAcceptanceTestsThatPassAdmitTheChange(t *testing.T) {
	useGolangci(t)
	f := unfinishedTask(t, layout{})
	f.write("lib/lib.go", cleanLibrary)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	claim := claimFor(t, result, admission.DimRequirements)
	if claim.State != admission.ClaimPass {
		t.Errorf("requirements-compliance = %s (%s), want PASS: the named test ran and passed", claim.State, claim.Reason)
	}
	if got := result.Contract.Acceptance; len(got) != 1 || !got[0].Committed {
		t.Errorf("contract acceptance = %+v, want the one test the base revision committed", got)
	}
}

// TestBypassAnAcceptanceTestTheChangeUnlistsStillBinds closes the cheapest way
// past a requirement: deleting the line, or the file, that states it.
func TestBypassAnAcceptanceTestTheChangeUnlistsStillBinds(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := unfinishedTask(t, lay)
		f.write("lib/doc.go", "// Package lib holds the fixture's one function.\npackage lib\n")
		if err := os.Remove(filepath.Join(f.moduleDir, "goharness.task.yaml")); err != nil {
			t.Fatalf("deleting the contract: %v", err)
		}

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted || result.Decision.SufficientForCompletion {
			t.Fatalf("verdict = %s, sufficient = %t, want the committed acceptance test to hold the change back",
				result.Decision.Verdict, result.Decision.SufficientForCompletion)
		}
		claim := claimFor(t, result, admission.DimRequirements)
		if claim.State != admission.ClaimInconclusive || !slices.Contains(claim.MissingEvidence, admission.KindAcceptance) {
			t.Errorf("requirements-compliance = %s missing %v, want INCONCLUSIVE on %s",
				claim.State, claim.MissingEvidence, admission.KindAcceptance)
		}
		if !strings.Contains(claim.Reason, "TestAnswer") {
			t.Errorf("requirements-compliance reason %q does not name the test that failed", claim.Reason)
		}
	})
}
