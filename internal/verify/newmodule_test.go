package verify_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// newModuleRepository is a repository whose only commit holds no Go module,
// with a module written below its root and not yet tracked. The base revision
// has no directory where the module is, which is the state of every module on
// the day it is created.
func newModuleRepository(t *testing.T, library string) *fixture {
	t.Helper()
	provisionSnapshot(t)
	f := newFixtureIn(t, subdirLayout())
	f.writeRepo("README.md", "a repository that predates its first module\n")
	f.git("add", "README.md")
	f.git("commit", "--no-gpg-sign", "-m", "a commit that holds no module")
	f.write("lib/lib.go", library)
	f.write("lib/lib_test.go", cleanLibraryTest)
	return f
}

// TestANewModuleInACommittedRepositoryIsJudged is the guard for the moved
// module below: a module the base revision never held is the change, it is
// verified against an empty base, and a clean one is admitted.
func TestANewModuleInACommittedRepositoryIsJudged(t *testing.T) {
	useGolangci(t)
	f := newModuleRepository(t, cleanLibrary)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if !result.Change.NewModule || !result.BaseCompared {
		t.Errorf("new module = %t, base compared = %t, want both: the base revision holds no module here",
			result.Change.NewModule, result.BaseCompared)
	}
	if result.Mutation == nil || result.Mutation.Targets == 0 {
		t.Errorf("mutation = %+v, want its functions offered for mutation: a new module's tests still have to observe it",
			result.Mutation)
	}
}

func TestANewModuleAnswersForEveryFindingInIt(t *testing.T) {
	useGolangci(t)
	f := newModuleRepository(t, suppressedLibrary)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictRejected)
	if !slices.Contains(blockingRules(result.Evidence), policy.RuleSuppressNolint) {
		t.Fatalf("blocking rules = %v, want %s", blockingRules(result.Evidence), policy.RuleSuppressNolint)
	}
	for _, e := range result.Evidence {
		if e.State != evidence.StateNew {
			t.Errorf("%s at %s is %q, want new: nothing in a new module predates the change", e.RuleID, e.File, e.State)
		}
	}
}

// TestBypassAMovedModuleIsNotJudgedAsNew closes the route the new-module case
// would otherwise open: a module moved to another directory has no go.mod at
// its new path in the base revision, and judged as new it would lose every
// comparison against the code it was, test weakening included.
func TestBypassAMovedModuleIsNotJudgedAsNew(t *testing.T) {
	useGolangci(t)
	provisionSnapshot(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.commit("the module where it started")
	f.git("mv", "backend", "service")

	result, err := verify.Run(t.Context(), "test", verify.Options{
		Mode: verify.ModeVerify, Dir: filepath.Join(f.dir, "service"),
	})
	if err != nil {
		t.Fatalf("verify.Run on the moved module: %v", err)
	}
	keepReport(t, result)
	if result.Decision.Verdict == admission.VerdictAdmitted || result.Decision.SufficientForCompletion {
		t.Fatalf("verdict = %s, sufficient = %t, want a moved module refused as a new one",
			result.Decision.Verdict, result.Decision.SufficientForCompletion)
	}
	if result.Change.NewModule || result.Change.MovedFrom != "backend" {
		t.Errorf("new module = %t, moved from = %q, want the base location backend",
			result.Change.NewModule, result.Change.MovedFrom)
	}
	named := slices.ContainsFunc(result.Unproducible, func(u admission.Unproducible) bool {
		return u.Kind == admission.KindChangeVisible && strings.Contains(u.Reason, "backend")
	})
	if !named {
		t.Errorf("unproducible = %+v, want %s naming where the base holds the module",
			result.Unproducible, admission.KindChangeVisible)
	}
}
