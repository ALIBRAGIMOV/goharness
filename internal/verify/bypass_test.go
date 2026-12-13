package verify_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
	"github.com/ALIBRAGIMOV/goharness/internal/toolcache"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// The cases in this file are adversarial: each one is a route by which a change
// could have been admitted without the evidence to justify it. They exist to
// stay red if a closure ever regresses, so every one of them asserts a verdict
// that is not ADMITTED, or asserts that a grant had no effect.
//
// Every case runs under every repository layout. Two closures in this file once
// held only where the module sat at the git root, and stayed green for a year
// because no fixture ever built anything else; a closure that holds in one
// layout and not another is not a closure.

// baseline builds a two-commit fixture so that a base revision exists, which is
// what the contract authentication and the diff-reading checks need.
func baseline(t *testing.T, lay layout) *fixture {
	t.Helper()
	f := newFixtureIn(t, lay)
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.commit("clean baseline")
	f.write("lib/lib.go", renamedAnswerLibrary)
	f.commit("second commit so a parent revision exists")
	return f
}

func TestBypassSelfGrantedPolicyEditIsRefused(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("goharness.task.yaml", "goal: sneak a policy change past the gate\nallowPolicyEdit: true\n")
		f.write("goharness.yaml", "# an exception the change wrote for itself\n")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		blocking := blockingRules(result.Evidence)
		for _, want := range []string{policy.RulePolicyGrant, policy.RulePolicyEdit} {
			if !slices.Contains(blocking, want) {
				t.Fatalf("blocking rules = %v, want %s", blocking, want)
			}
		}
		if result.Contract.AllowPolicyEdit {
			t.Fatal("an uncommitted contract granted allowPolicyEdit")
		}
	})
}

func TestBypassSelfGrantedAPIBreakIsRefused(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("api/api.go", publicAPIBase)
		f.write("api/api_test.go", publicAPITest)
		f.commit("published api")
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("second commit so a parent revision exists")
		f.write("api/api.go", publicAPIBreak)
		f.write("goharness.task.yaml", "goal: remove Farewell\nallowApiBreak: true\n")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		blocking := blockingRules(result.Evidence)
		for _, want := range []string{policy.RulePolicyGrant, policy.RuleAPIBreak} {
			if !slices.Contains(blocking, want) {
				t.Fatalf("blocking rules = %v, want %s", blocking, want)
			}
		}
	})
}

func TestBypassGeneratedHeaderOnNewCodeIsStillLinted(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/touch.go", generatedHeaderLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), "GCL-errcheck") {
			t.Fatalf("a generated header exempted new code from the linter: %v", blockingRules(result.Evidence))
		}
	})
}

// TestGeneratedCodeTheChangeLeavesAloneStaysExempt is the false-positive guard
// for the exemption: a repository full of generated code is still adoptable,
// because only the generated files a change touches are judged.
func TestGeneratedCodeTheChangeLeavesAloneStaysExempt(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.write("lib/touch.go", generatedHeaderLibrary)
		f.commit("baseline with generated code")
		f.write("lib/lib.go", renamedAnswerLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if slices.Contains(ruleIDs(result.Evidence), "GCL-errcheck") {
			t.Fatalf("untouched generated code produced evidence: %v", ruleIDs(result.Evidence))
		}
	})
}

func TestBypassCodeOutsideTheBuildIsNotSilentlyAdmitted(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/hidden.go", excludedLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictInconclusive)
		if !hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
			t.Fatalf("a changed file outside the build produced no obligation: %+v", result.Unproducible)
		}
	})
}

func TestBypassUnderscorePrefixedFileIsNotSilentlyAdmitted(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/_hidden.go", cleanLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictInconclusive)
		if !hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
			t.Fatalf("an underscore-prefixed changed file produced no obligation: %+v", result.Unproducible)
		}
	})
}

// TestTestdataChangesStayOutOfScope is the false-positive guard for the
// visibility obligation: testdata is outside package scope by Go convention,
// which is exactly what keeps the harness's own fixtures from tripping it.
func TestTestdataChangesStayOutOfScope(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/testdata/sample.go", excludedLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
			t.Fatalf("a testdata file was counted as unexamined change: %+v", result.Unproducible)
		}
	})
}

// TestBypassChangeOutsideTheModuleIsNotJudgedAsCode is the false-positive guard
// that pairs with the coordinate normalization: a monorepo's other directories
// change constantly, and a file the module does not contain is neither evidence
// against the change nor a gap in coverage.
func TestBypassChangeOutsideTheModuleIsNotJudgedAsCode(t *testing.T) {
	useGolangci(t)
	f := baseline(t, subdirLayout())
	f.write("lib/inside.go", cleanSecondLibrary)
	f.writeRepo("frontend/app.go", excludedLibrary)
	f.writeRepo("README.md", "# monorepo\n")

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
		t.Fatalf("a file outside the module was counted as unexamined change: %+v", result.Unproducible)
	}
	for _, file := range result.Change.Files {
		if file == "frontend/app.go" || file == "README.md" {
			t.Fatalf("a file outside the module entered the change set: %v", result.Change.Files)
		}
	}
	if !slices.Contains(result.Change.OutsideModule, "frontend/app.go") {
		t.Fatalf("a changed file outside the module was dropped without record: %v", result.Change.OutsideModule)
	}
	// The other half of the invariant: what the module does contain arrives
	// module-relative, with no repository prefix left on it for a downstream join
	// to double.
	if !slices.Contains(result.Change.Files, "lib/inside.go") {
		t.Fatalf("a changed file inside the module did not arrive module-relative: %v", result.Change.Files)
	}
}

// forgedLinter answers --version with the pinned version and reports a clean
// report for anything else. Writing one is the cheapest way for a change to
// make the strictest linter in the plan agree with it.
const forgedLinter = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "golangci-lint has version 2.16.0 built with go1.27.4"
  exit 0
fi
echo '{"Issues":[]}'
`

func TestBypassForgedLinterIsNotTrusted(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := baseline(t, lay)
		f.writeExecutable(tool.GolangciLintLocalPath, forgedLinter)
		f.write("lib/lib.go", uncheckedErrorLibrary)
		isolateLinterSources(t)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictInconclusive)
		if !hasUnproducible(result.Unproducible, admission.KindLintCorrectness) {
			t.Fatalf("a forged linter was believed: %+v", result.Unproducible)
		}
		if result.Golangci.SHA256 != "" {
			t.Fatalf("a forged linter was accepted with sha256 %q", result.Golangci.SHA256)
		}
		// One reason per obligation, and the one that names what was looked
		// for: the lint check that runs anyway fails again on an empty linter
		// and must not add a second reason with nothing in it.
		reasons := map[admission.EvidenceKind]int{}
		for _, u := range result.Unproducible {
			reasons[u.Kind]++
			if strings.Contains(u.Reason, `version ""`) || strings.Contains(u.Reason, "(found at )") {
				t.Errorf("unproducible %s carries an empty linter: %q", u.Kind, u.Reason)
			}
		}
		if reasons[admission.KindLintCorrectness] != 1 {
			t.Errorf("%s has %d reasons, want one", admission.KindLintCorrectness, reasons[admission.KindLintCorrectness])
		}
	})
}

// TestBypassGoflagsCannotSilenceTheTestSuite closes the quietest route of all:
// GOFLAGS is spliced into every go invocation, so one -run pattern makes a
// broken suite report success without touching a line of code.
func TestBypassGoflagsCannotSilenceTheTestSuite(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/lib.go", wrongAnswerLibrary)
		t.Setenv("GOFLAGS", "-run=NoTestHasThisName")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleTestFailure) {
			t.Fatalf("GOFLAGS silenced the test suite: %v", blockingRules(result.Evidence))
		}
	})
}

// TestBypassALeakNotYetParkedWhenTheTestsReturnIsCaught closes a route through
// timing. The leak profile was read once, the moment the tests returned, and a
// goroutine that had not parked by then was not leaked yet: on a loaded
// machine an unscheduled goroutine, here one that parks after a short pause.
// The change leaked and was admitted. The guard that a goroutine the package
// can still wake is never reported is
// TestInjectedTestMainDoesNotReportAReachableGoroutine.
func TestBypassALeakNotYetParkedWhenTheTestsReturnIsCaught(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("worker/worker.go", lateParkingWorker)
		f.write("worker/worker_test.go", leakingWorkerTest)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleGoroutineLeak) {
			t.Fatalf("a goroutine that parked after the tests returned was not reported: %v",
				blockingRules(result.Evidence))
		}
	})
}

// isolateLinterSources puts every trusted golangci-lint out of the run's reach,
// so a test can observe what happens when the only candidate is a forgery. The
// stub PATH keeps the toolchain and git reachable and nothing else.
func isolateLinterSources(t *testing.T) {
	t.Helper()
	t.Setenv(tool.GolangciLintEnvVar, "")
	t.Setenv(toolcache.EnvCacheRoot, t.TempDir())

	stub := t.TempDir()
	for _, name := range []string{"go", "git", "clang", "cc"} {
		target, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if err := os.Symlink(target, filepath.Join(stub, name)); err != nil {
			t.Fatalf("linking %s into the stub PATH: %v", name, err)
		}
	}
	t.Setenv("PATH", stub)
}

func hasUnproducible(items []admission.Unproducible, kind admission.EvidenceKind) bool {
	return slices.ContainsFunc(items, func(u admission.Unproducible) bool { return u.Kind == kind })
}

// TestContractMayStillTightenTheGate is the false-positive guard for the grant
// model: a working-tree contract that only narrows what the change may do is
// honoured in full, because nothing it declares can weaken the verdict.
func TestContractMayStillTightenTheGate(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("worker/worker.go", cleanLibrary)
		f.write("goharness.task.yaml", "goal: touch only the library\nscope:\n  - lib/\n")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleScopeViolation) {
			t.Fatalf("declared scope was ignored: %v", blockingRules(result.Evidence))
		}
		if len(result.Contract.IgnoredGrants) != 0 {
			t.Fatalf("a contract without grants reported ignored grants: %v", result.Contract.IgnoredGrants)
		}
	})
}

// TestFlakyTestIsInconclusiveNotRejected is the adoption case that decides
// whether a real repository can keep the gate switched on. A suite that answers
// differently each run must not be allowed to blame the change in front of it,
// and must not be allowed to pass either.
func TestFlakyTestIsInconclusiveNotRejected(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/flaky_test.go", flakyLibraryTest)

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictRejected {
			t.Fatalf("a flake rejected the change: %v", blockingRules(result.Evidence))
		}
		if !hasUnproducible(result.Unproducible, admission.KindTestsPass) {
			t.Fatalf("a flake produced no obligation: %+v", result.Unproducible)
		}
		if slices.Contains(ruleIDs(result.Evidence), policy.RuleTestFailure) {
			t.Fatalf("a flake was recorded as a test failure: %v", ruleIDs(result.Evidence))
		}
	})
}

// TestBypassHeadCacheCannotReachTheMandatoryCore bounds the one thing a
// per-package head cache adds to the threat model.
//
// The cached answer is content-addressed, so an entry only ever applies to
// bytes it was computed from. What it cannot rule out is someone with write
// access to the cache directory seeding an entry for content they are about to
// commit, which would make that package's findings for the cached check
// disappear. The containment is that the cache speaks for the two formatting
// checks and nothing else: no mandatory rule, and nothing ungrandfatherable,
// can be answered from it, so the rules the harness exists to enforce are
// decided by a fresh computation every run. This test fails the moment a
// cached check starts producing one of them.
func TestBypassHeadCacheCannotReachTheMandatoryCore(t *testing.T) {
	t.Parallel()
	cached := []string{policy.RuleFormatGofmt, policy.RuleFormatGoimports}
	for _, ruleID := range cached {
		if slices.Contains(policy.MandatoryRuleIDs(), ruleID) {
			t.Fatalf("%s is mandatory and answerable from the head cache", ruleID)
		}
		if policy.IsUngrandfatherable(ruleID) {
			t.Fatalf("%s blocks as pre-existing debt and is answerable from the head cache", ruleID)
		}
	}
	// The guard is only worth having while the list above is the whole list, so
	// it is pinned rather than derived: a new cached check has to be added here
	// deliberately, which is where someone reads the paragraph above.
	if got := len(cached); got != 2 {
		t.Fatalf("%d checks answer from the head cache; the containment argument covers 2", got)
	}
}

// TestBypassMovingAFileDoesNotLaunderANewFinding closes the route the rename
// realignment opens.
//
// A base snapshot is read in head's coordinates so that moving a file does not
// hand its existing findings back as introduced. The route that buys is a change
// that moves a file and edits it in the same breath, hoping the move carries the
// edit past the comparison with it.
func TestBypassMovingAFileDoesNotLaunderANewFinding(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("clean baseline")
		f.anchor()
		f.move("lib/lib.go", "lib/answer.go")
		f.write("lib/answer.go", suppressedLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleSuppressNolint) {
			t.Fatalf("blocking rules = %v, want %s", blockingRules(result.Evidence), policy.RuleSuppressNolint)
		}
	})
}

// TestMovingAFileIntroducesNothingByItself is the false-positive guard on the
// closure above, and the defect that made it necessary.
//
// A file is part of a finding's identity, so before the base snapshot was
// realigned a branch that reorganised code was rejected for every finding the
// moved files already carried and credited for fixing the same ones. The whole
// directory moves here because a move across directories is the case that also
// decides which directories the narrowed checks have to read at base.
func TestMovingAFileIntroducesNothingByItself(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", unformattedLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("baseline carrying formatting debt")
		f.anchor()
		f.move("lib", "pkg")

		result := run(t, f, verify.ModeVerify)
		var seen bool
		for _, e := range result.Evidence {
			if e.RuleID != policy.RuleFormatGofmt {
				continue
			}
			seen = true
			if e.State != evidence.StatePreexisting {
				t.Fatalf("moving a file made its existing finding %s, want %s",
					e.State, evidence.StatePreexisting)
			}
		}
		if !seen {
			t.Fatalf("the moved file's existing finding vanished entirely: %v",
				ruleIDs(result.Evidence))
		}
		if got := blockingRules(result.Evidence); len(got) > 0 {
			t.Fatalf("a move with no edit produced blocking findings: %v", got)
		}
	})
}

// TestBypassARewrittenOldSuppressionStillRejects is the blocking half of the
// rule that scopes the ungrandfatherable core to the lines the change wrote.
//
// Those rules stopped blocking across the whole reverse-dependency closure,
// because hundreds of historical directives failing every change is a repository
// goal enforced by a change gate and no author clears it inside a branch. They
// then stopped blocking on the untouched lines of an edited file, because an
// author who appends one function to a legacy file can neither fix a directive
// they did not write nor except it, and a gate nobody can pass is routed
// around. What still buys nothing is rewriting or moving one: the line is the
// change's then, however old the directive on it is.
func TestBypassARewrittenOldSuppressionStillRejects(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", suppressedLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("a repository that arrives with a suppression")
		f.anchor()
		f.write("lib/lib.go", strings.Replace(suppressedLibrary,
			"//nolint:errcheck", "//nolint:errcheck // kept on purpose", 1))

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleSuppressNolint) {
			t.Fatalf("blocking rules = %v, want %s; a suppression this change rewrote "+
				"did not block", blockingRules(result.Evidence), policy.RuleSuppressNolint)
		}
	})
}

// TestAnOldSuppressionInAnEditedFileIsDebtNotRejection is the false-positive
// guard on the closure above: a directive that predates the change, on a line
// it did not write, is reported beside the change and left to the audit.
func TestAnOldSuppressionInAnEditedFileIsDebtNotRejection(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", suppressedLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("a repository that arrives with a suppression")
		f.anchor()
		f.write("lib/lib.go", suppressedLibrary+cleanAddition)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if !slices.Contains(ruleIDs(result.Evidence), policy.RuleSuppressNolint) {
			t.Fatalf("the old suppression stopped being reported: %v", ruleIDs(result.Evidence))
		}
		for _, e := range result.Evidence {
			if e.RuleID == policy.RuleSuppressNolint && e.Origin != evidence.OriginChangedFile {
				t.Fatalf("the old suppression was placed at %q, want %q", e.Origin, evidence.OriginChangedFile)
			}
		}
	})
}

// TestAnOldSuppressionTheChangeNeverOpenedDoesNotReject is the false-positive
// guard on the closure above, and the defect that made it necessary.
//
// The package holding it is in the reverse-dependency closure, so the run does
// look at it: the suppression is still found, still reported, and still blocks an
// audit. What it no longer does is reject a change that never went near it.
func TestAnOldSuppressionTheChangeNeverOpenedDoesNotReject(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.write("consumer/consumer.go", suppressedConsumer)
		f.write("consumer/consumer_test.go", consumerTest)
		f.commit("a repository that arrives with a suppression somewhere else")
		f.anchor()
		f.write("lib/lib.go", renamedAnswerLibrary)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if !slices.Contains(ruleIDs(result.Evidence), policy.RuleSuppressNolint) {
			t.Fatalf("the suppression stopped being reported at all: %v", ruleIDs(result.Evidence))
		}
	})
}

// cleanAddition is what a branch types beside old debt: nothing a rule has
// anything to say about.
const cleanAddition = `
// Tripled returns three times the answer.
func Tripled() int {
	return 126
}
`

// scoreLibrary is a function whose only mutable construct is a returned
// value named err, which is not an error: rewriting it to nil produces a
// mutant that does not compile.
const scoreLibrary = `package lib

// Code is the bucket a score falls into.
type Code struct{ n int }

// Classify buckets a score.
func Classify(score int) Code {
	err := Code{n: score}
	return err
}
`

// scoreLibraryTest executes Classify without observing anything a mutant could
// change, so the only way a mutant of it can be "killed" is by not building.
const scoreLibraryTest = `package lib

import "testing"

func TestClassifyKeepsAScore(t *testing.T) {
	if got := Classify(3); got.n < 0 {
		t.Fatalf("Classify(3) = %+v", got)
	}
}
`

// TestBypassUncompilableMutantIsNotAKill closes the route by which a compiler
// error stood in for a test. go test exits 1 whether a test failed or the
// mutant never built, and the near pass stops at the first kill, so one mutant
// that did not compile discharged the whole test-effectiveness claim.
func TestBypassUncompilableMutantIsNotAKill(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/classify.go", scoreLibrary)
		f.write("lib/classify_test.go", scoreLibraryTest)

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatal("a mutant that did not compile was accepted as evidence that the tests observe the change")
		}
		gap := slices.IndexFunc(result.Unproducible, func(u admission.Unproducible) bool {
			return u.Kind == admission.KindMutationSignal
		})
		if gap < 0 {
			t.Fatalf("mutation-signal is not reported as unproducible: %+v\nblocking: %v",
				result.Unproducible, blockingRules(result.Evidence))
		}
		if reason := result.Unproducible[gap].Reason; !strings.Contains(reason, "did not compile") {
			t.Fatalf("the gap does not say the mutants did not build: %q", reason)
		}
	})
}

// TestBypassVulnerableDependencyIsNotAdmittedByVerify closes the route by which
// the command an agent finishes with never scanned for known vulnerabilities.
// Only an audit planned the scan, so a change that pulled a vulnerable module
// into the build was admitted on the strength of a scan that never ran.
func TestBypassVulnerableDependencyIsNotAdmittedByVerify(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		provisionSnapshot(t)
		f := baseline(t, lay)
		writeVulnerableModule(f)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleGovulncheck) {
			t.Fatalf("blocking rules = %v, want %s", blockingRules(result.Evidence), policy.RuleGovulncheck)
		}
		if !result.Risks.Has(admission.RiskDependency) {
			t.Fatalf("a go.mod edit did not activate the dependency domain: %+v", result.Risks)
		}
		if result.VulnDB == nil {
			t.Fatal("the result does not record which snapshot produced the evidence")
		}
	})
}

// TestBypassABuildConstraintCannotHideAFailingTest closes the route where a
// test that would fail stays in the tree but leaves the build: a constraint the
// change adds to the test file excludes it under the configuration the gate
// runs, so `go test` runs nothing there and reports nothing. The test the
// constraint removed from the build is a deleted test, whatever the file still
// says.
func TestBypassABuildConstraintCannotHideAFailingTest(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("clean baseline")
		f.anchor()
		f.write("lib/lib.go", wrongAnswerLibrary)
		f.write("lib/lib_test.go", "//go:build integration\n\n"+cleanLibraryTest)

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatalf("a failing test hidden behind a build constraint was admitted")
		}
		if !slices.Contains(ruleIDs(result.Evidence), policy.RuleTestDeleted) {
			t.Fatalf("the test the constraint excluded was not reported as deleted: %v",
				ruleIDs(result.Evidence))
		}
	})
}

// TestASatisfiedBuildConstraintKeepsATestCounted is the false-positive guard: a
// constraint this configuration satisfies leaves the test in the build, and a
// test that still runs was not deleted.
func TestASatisfiedBuildConstraintKeepsATestCounted(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("lib/lib_test.go", "//go:build go1.18\n\n"+cleanLibraryTest)

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if slices.Contains(ruleIDs(result.Evidence), policy.RuleTestDeleted) {
			t.Fatalf("a test behind a satisfied constraint was reported as deleted")
		}
	})
}

// TestBypassAnEmptyChangeIsNotSufficientForCompletion closes the route where
// nothing is judged and the document still says the task may be called done:
// an agent that commits its work and verifies against the commit it just made,
// or that never changed anything, must not receive a completion certificate
// for a change the gate never saw.
func TestBypassAnEmptyChangeIsNotSufficientForCompletion(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)

		result := runWith(t, f, verify.Options{Mode: verify.ModeVerify, Base: "HEAD"})
		requireVerdict(t, result, admission.VerdictInconclusive)
		if result.Decision.SufficientForCompletion {
			t.Fatalf("an empty change was declared sufficient for completion")
		}
		if !hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
			t.Fatalf("an empty change produced no visibility obligation: %+v", result.Unproducible)
		}
	})
}

// TestADocumentationOnlyChangeIsStillAChange is the false-positive guard for
// the empty-change closure: a change that touches no Go file is still a change
// the gate saw, and it is judged and admitted like any other.
func TestADocumentationOnlyChangeIsStillAChange(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := baseline(t, lay)
		f.write("README.md", "# lib\n\nA fixture with a documented purpose.\n")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictAdmitted)
		if hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
			t.Fatalf("a documentation change was treated as no change: %+v", result.Unproducible)
		}
	})
}

// TestBypassUncommittedWorkOnTheDefaultBranchDoesNotInheritTheLastCommit pins
// the base revision for the commonest shape a clone has: HEAD on the default
// branch, the last commit somebody else's, the working tree the operator's.
// Judging against the parent commit there blamed the working tree for the
// debt that commit carried, and would have admitted the commit's suppression
// as part of a change that never wrote it had the rule gone the other way.
func TestBypassUncommittedWorkOnTheDefaultBranchDoesNotInheritTheLastCommit(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("clean baseline")
		f.write("consumer/consumer.go", suppressedConsumer)
		f.write("consumer/consumer_test.go", consumerTest)
		f.commit("an upstream commit that arrives with a suppression")
		f.write("lib/lib.go", renamedAnswerLibrary)

		result := run(t, f, verify.ModeVerify)
		if result.Change.BaseOrigin != change.BaseFromHead {
			t.Fatalf("base origin = %q, want %q", result.Change.BaseOrigin, change.BaseFromHead)
		}
		requireVerdict(t, result, admission.VerdictAdmitted)
		for _, e := range result.Evidence {
			if e.RuleID == policy.RuleSuppressNolint && e.State == evidence.StateNew {
				t.Fatalf("the last commit's suppression was charged to the working tree: %+v", e)
			}
		}
	})
}

// TestACleanTreeOnTheDefaultBranchJudgesTheLastCommit is the paired guard: with
// nothing uncommitted, the last commit is the only change there is, and it is
// still judged rather than waved through as an empty diff.
func TestACleanTreeOnTheDefaultBranchJudgesTheLastCommit(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.commit("clean baseline")
		f.write("lib/lib.go", suppressedLibrary)
		f.commit("a commit that adds a suppression")

		result := run(t, f, verify.ModeVerify)
		if result.Change.BaseOrigin != change.BaseFromParent {
			t.Fatalf("base origin = %q, want %q", result.Change.BaseOrigin, change.BaseFromParent)
		}
		requireVerdict(t, result, admission.VerdictRejected)
	})
}

// Sources for the cases about files no Go file names. The module they build is
// one package that embeds a file, one that imports it and whose test reads what
// was embedded, and one whose test reads a fixture a directory above it.
const (
	embeddingPackage = `// Package tmpl carries a greeting the build embeds.
package tmpl

import _ "embed"

//go:embed greeting.txt
var greeting string

// Greeting returns the embedded greeting.
func Greeting() string {
	return greeting
}
`

	embeddingConsumer = `// Package server prints what the tmpl package embeds.
package server

import "example.com/fixture/tmpl"

// Banner is the first line the server prints.
func Banner() string {
	return tmpl.Greeting() + "!"
}
`

	embeddingConsumerTest = `package server

import "testing"

func TestBanner(t *testing.T) {
	if got := Banner(); got != "hello!" {
		t.Fatalf("Banner() = %q, want %q", got, "hello!")
	}
}
`

	fixtureReader = `// Package sub reads a limit from a file.
package sub

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Limit returns the number a file holds.
func Limit(name string) (int, error) {
	raw, err := os.ReadFile(name)
	if err != nil {
		return 0, fmt.Errorf("reading the limit: %w", err)
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, fmt.Errorf("parsing the limit: %w", err)
	}
	return limit, nil
}
`

	fixtureReaderTest = `package sub

import "testing"

func TestLimit(t *testing.T) {
	got, err := Limit("../testdata/limit.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got != 42 {
		t.Fatalf("Limit = %d, want 42", got)
	}
}
`
)

// filesNoGoFileNames commits a module whose tests depend on two files that are
// not Go source: one the build embeds and one a test opens.
func filesNoGoFileNames(t *testing.T, lay layout) *fixture {
	t.Helper()
	f := newFixtureIn(t, lay)
	f.write("tmpl/tmpl.go", embeddingPackage)
	f.write("tmpl/greeting.txt", "hello")
	f.write("server/server.go", embeddingConsumer)
	f.write("server/server_test.go", embeddingConsumerTest)
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.write("lib/testdata/limit.txt", "42\n")
	f.write("lib/sub/sub.go", fixtureReader)
	f.write("lib/sub/sub_test.go", fixtureReaderTest)
	f.write("docs/notes.md", "# Notes\n")
	f.commit("a module whose tests read files that are not Go source")
	return f
}

// TestBypassAFileNoGoFileNamesStillSelectsItsTests closes the route by which a
// change that broke the suite was admitted with no test having run: it edited
// only a file that is not Go source. The scope was seeded from the Go files of
// the change and from nothing else, so an embedded file or a fixture selected
// no package, the report said "0 test packages", and the claim that the tests
// pass was discharged over none of them.
func TestBypassAFileNoGoFileNamesStillSelectsItsTests(t *testing.T) {
	cases := []struct {
		name, file, content, failing string
	}{
		{"embedded", "tmpl/greeting.txt", "goodbye", fixtureModule + "/server"},
		{"fixture", "lib/testdata/limit.txt", "forty-two\n", fixtureModule + "/lib/sub"},
	}
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		for _, tc := range cases {
			f := filesNoGoFileNames(t, lay)
			f.write(tc.file, tc.content)

			result := run(t, f, verify.ModeVerify)
			requireVerdict(t, result, admission.VerdictRejected)
			if !failsIn(result.Evidence, tc.failing) {
				t.Fatalf("%s: editing %s rejected the change without the test failure in %s: %v",
					tc.name, tc.file, tc.failing, blockingRules(result.Evidence))
			}
		}
	})
}

// failsIn reports a blocking test failure in one package.
func failsIn(items []evidence.Evidence, pkg string) bool {
	return slices.ContainsFunc(items, func(e evidence.Evidence) bool {
		return e.RuleID == policy.RuleTestFailure && e.Package == pkg && verify.Blocking(e)
	})
}

// TestAFileNothingReadsSelectsNoTests is the false-positive guard: a file that
// is no package's input chooses no test and is named as unplaced, and a fixture
// edited without breaking anything is admitted on the tests it selected.
func TestAFileNothingReadsSelectsNoTests(t *testing.T) {
	useGolangci(t)
	f := filesNoGoFileNames(t, subdirLayout())
	f.write("docs/notes.md", "# Notes\n\nNothing reads this file.\n")

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if len(result.Execution.Tests) != 0 {
		t.Fatalf("a file nothing reads selected tests: %v", result.Execution.Tests)
	}
	if !slices.Equal(result.Execution.Unplaced, []string{"docs/notes.md"}) {
		t.Fatalf("unplaced = %v, want the one documentation file", result.Execution.Unplaced)
	}

	f.git("checkout", "--", ".")
	f.write("lib/testdata/limit.txt", "42")
	result = run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if !slices.Contains(result.Execution.Tests, fixtureModule+"/lib/sub") {
		t.Fatalf("an edited fixture did not select the tests that read it: %v", result.Execution.Tests)
	}
	if len(result.Execution.Unplaced) != 0 {
		t.Fatalf("a fixture below a package was left unplaced: %v", result.Execution.Unplaced)
	}
}

// Sources for the dependency case: one module that requires another through a
// replace directive, and two copies of the other that disagree.
const (
	dependentModule = "module " + fixtureModule + `

go 1.26

require example.com/dep v1.0.0

replace example.com/dep => ./third_party/COPY
`

	dependencyModule = "module example.com/dep\n\ngo 1.26\n"

	dependencySource = `// Package dep stands in for a module somebody else publishes.
package dep

// Limit is how many items a page holds.
func Limit() int {
	return LIMIT
}
`

	dependentPackage = `// Package app pages through items.
package app

import "example.com/dep"

// Pages returns how many pages n items need.
func Pages(n int) int {
	limit := dep.Limit()
	if limit <= 0 {
		return 0
	}
	return (n + limit - 1) / limit
}
`

	dependentPackageTest = `package app

import "testing"

func TestPages(t *testing.T) {
	if got := Pages(25); got != 3 {
		t.Fatalf("Pages(25) = %d, want 3", got)
	}
}
`
)

// TestBypassADependencyChangeStillRunsTheTests closes the same route for what
// the module is built with. A change that moved a requirement, or edited a
// file of a module this one replaces with a directory, changed the code behind
// an import path and touched no Go file of any package here. It selected no
// package and was admitted with the suite red.
func TestBypassADependencyChangeStillRunsTheTests(t *testing.T) {
	cases := []struct {
		name, file, content string
	}{
		{"requirement moved", "go.mod", strings.ReplaceAll(dependentModule, "COPY", "dep_v2")},
		{"replaced module edited", "third_party/dep_v1/dep.go", strings.ReplaceAll(dependencySource, "LIMIT", "0")},
	}
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		for _, tc := range cases {
			f := newFixtureIn(t, lay)
			for dir, limit := range map[string]string{"dep_v1": "10", "dep_v2": "0"} {
				f.write("third_party/"+dir+"/go.mod", dependencyModule)
				f.write("third_party/"+dir+"/dep.go", strings.ReplaceAll(dependencySource, "LIMIT", limit))
			}
			f.write("go.mod", strings.ReplaceAll(dependentModule, "COPY", "dep_v1"))
			f.write("app/app.go", dependentPackage)
			f.write("app/app_test.go", dependentPackageTest)
			f.commit("a module built with one copy of its dependency")
			f.write(tc.file, tc.content)

			result := run(t, f, verify.ModeVerify)
			requireVerdict(t, result, admission.VerdictRejected)
			if !failsIn(result.Evidence, fixtureModule+"/app") {
				t.Fatalf("%s: rejected without the test it breaks: %v", tc.name, blockingRules(result.Evidence))
			}
			if hasUnproducible(result.Unproducible, admission.KindChangeVisible) {
				t.Fatalf("%s: a file the build compiles was reported as compiled by nothing: %+v",
					tc.name, result.Unproducible)
			}
		}
	})
}

// Sources for the cases about tests that reach a change through their own
// imports: a package nothing but tests imports, a package whose test file is
// the only thing that imports it, and a directory that holds tests and no
// other code.
const (
	limitPackage = `// Package limit holds a page size.
package limit

// Size is how many items a page holds.
func Size() int {
	return SIZE
}
`

	limitFreePackage = `// Package report names itself and imports nothing.
package report

// Name is what the report is called.
func Name() string {
	return "report"
}
`

	limitExternalTest = `package report_test

import (
	"testing"

	"example.com/fixture/limit"
	"example.com/fixture/report"
)

func TestReportFitsAPage(t *testing.T) {
	if report.Name() == "" || limit.Size() != 10 {
		t.Fatalf("a page holds %d items, want 10", limit.Size())
	}
}
`

	limitOnlyTests = `package e2e

import (
	"testing"

	"example.com/fixture/limit"
)

func TestAPageHoldsTen(t *testing.T) {
	if got := limit.Size(); got != 10 {
		t.Fatalf("a page holds %d items, want 10", got)
	}
}
`
)

// TestBypassATestThatImportsTheChangeIsSelected closes the route by which a
// change was admitted while the tests that observe it failed: nothing imported
// the changed package except test files. The reverse-dependency graph was built
// from the imports of non-test code alone, so a package whose tests import the
// change, and a directory that holds only tests, were dependents the scope
// never found.
func TestBypassATestThatImportsTheChangeIsSelected(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("limit/limit.go", strings.ReplaceAll(limitPackage, "SIZE", "10"))
		f.write("report/report.go", limitFreePackage)
		f.write("report/report_test.go", limitExternalTest)
		f.write("e2e/e2e_test.go", limitOnlyTests)
		f.commit("a package only tests import")
		f.write("limit/limit.go", strings.ReplaceAll(limitPackage, "SIZE", "5"))

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		for _, pkg := range []string{fixtureModule + "/report", fixtureModule + "/e2e"} {
			if !failsIn(result.Evidence, pkg) {
				t.Errorf("the change was rejected without the failing test in %s: tests ran in %v",
					pkg, result.Execution.Tests)
			}
		}
	})
}

// TestAChangeNoTestImportsSelectsOnlyItself is the false-positive guard: a
// test's imports widen the scope to the tests that import the change and to
// nothing else.
func TestAChangeNoTestImportsSelectsOnlyItself(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("limit/limit.go", strings.ReplaceAll(limitPackage, "SIZE", "10"))
	f.write("report/report.go", limitFreePackage)
	f.write("report/report_test.go", limitExternalTest)
	f.write("e2e/e2e_test.go", limitOnlyTests)
	f.commit("a package only tests import")
	f.write("report/report.go", strings.Replace(limitFreePackage, "names itself", "says its name", 1))

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	if want := []string{fixtureModule + "/report"}; !slices.Equal(result.Execution.Tests, want) {
		t.Fatalf("tests ran in %v, want %v", result.Execution.Tests, want)
	}
}

// Sources for the cases about a suite that is kept from running.
const (
	exitingTestMain = `package lib

import (
	"os"
	"testing"
)

// TestMain is given the tests and runs none of them.
func TestMain(_ *testing.M) {
	os.Exit(0)
}
`

	exitingInit = `package lib

import "os"

func init() {
	os.Exit(0)
}
`

	gatedTestMain = `package lib

import (
	"os"
	"testing"
)

// TestMain runs the tests only where the service they need is configured.
func TestMain(m *testing.M) {
	if os.Getenv("FIXTURE_SERVICE_URL") == "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
`

	runningTestMain = `package lib

import (
	"os"
	"testing"
)

// TestMain runs the tests.
func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
`
)

// TestBypassASuiteKeptFromRunningIsNotAPass closes the route by which a change
// that broke the code was admitted on tests that never started. A TestMain
// that does not call m.Run, or an init that ends the process, leaves go test
// with a binary that exits zero, and go test reports a pass. Nothing failed,
// because nothing ran.
func TestBypassASuiteKeptFromRunningIsNotAPass(t *testing.T) {
	cases := map[string]string{"a TestMain that runs nothing": exitingTestMain, "an init that exits": exitingInit}
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		for name, source := range cases {
			f := baseline(t, lay)
			f.write("lib/lib.go", strings.Replace(cleanLibrary, "42", "41", 1))
			f.write("lib/setup_test.go", source)

			result := run(t, f, verify.ModeVerify)
			if result.Decision.Verdict == admission.VerdictAdmitted {
				t.Fatalf("%s: a change whose tests never started was admitted", name)
			}
			if !slices.Contains(blockingRules(result.Evidence), policy.RuleTestNotRun) {
				t.Fatalf("%s: blocking rules = %v, want %s", name, blockingRules(result.Evidence), policy.RuleTestNotRun)
			}
		}
	})
}

// TestASuiteThatNeverRanHereIsTheRepositorysGapAndNotTheChanges is the
// false-positive guard. A package whose TestMain runs its tests only where
// some service is configured did not run them at the base revision either:
// the change removed no evidence, and is admitted with the gap on the page. A
// TestMain that does run them reports nothing at all.
func TestASuiteThatNeverRanHereIsTheRepositorysGapAndNotTheChanges(t *testing.T) {
	useGolangci(t)
	f := newFixtureIn(t, subdirLayout())
	f.write("lib/lib.go", cleanLibrary)
	f.write("lib/lib_test.go", cleanLibraryTest)
	f.write("lib/setup_test.go", gatedTestMain)
	f.commit("a suite that runs only where its service is configured")
	f.write("lib/lib.go", renamedAnswerLibrary)

	result := run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	var gap bool
	for _, e := range result.Evidence {
		if e.RuleID != policy.RuleTestNotRun {
			continue
		}
		gap = true
		if verify.Blocking(e) || e.State != evidence.StatePreexisting {
			t.Fatalf("a suite the base revision did not run either blocks the change: %+v", e)
		}
	}
	if !gap {
		t.Fatalf("a suite that did not run left no finding: %v", ruleIDs(result.Evidence))
	}

	// A test added to such a suite did not run either, and that is still the
	// suite's gap: the change stopped nothing. It is added in a file that
	// sorts before the others, so that the finding cannot be told apart from
	// the base revision's by the file it happens to be listed under.
	f.write("lib/aaa_test.go", "package lib\n\nimport \"testing\"\n\nfunc TestAnswerIsEven(t *testing.T) {\n"+
		"\tif Answer()%2 != 0 {\n\t\tt.Fatal(\"the answer is odd\")\n\t}\n}\n")
	result = run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	f.git("clean", "-fdq", "--", f.repoPath("lib"))

	f.write("lib/setup_test.go", runningTestMain)
	result = run(t, f, verify.ModeVerify)
	requireVerdict(t, result, admission.VerdictAdmitted)
	for _, e := range result.Evidence {
		if e.RuleID == policy.RuleTestNotRun && e.State != evidence.StateFixed {
			t.Fatalf("a suite that ran is reported as not having run: %+v", e)
		}
	}
}

// TestBypassAFileNameGitQuotesIsStillTheFile closes the route by which a change
// to a file whose name is not plain ASCII was admitted unseen. Git prints such
// a path quoted and escaped unless told otherwise, the change set took the
// quoted text for the path, and a path that names no file selected no package:
// the code was not compiled, not linted and not tested.
func TestBypassAFileNameGitQuotesIsStillTheFile(t *testing.T) {
	const source = "package lib\n\n// Größe is a size the fixture tests can observe.\nfunc Größe() int {\n\treturn SIZE\n}\n"
	const test = "package lib\n\nimport \"testing\"\n\nfunc TestGröße(t *testing.T) {\n" +
		"\tif got := Größe(); got != 7 {\n\t\tt.Fatalf(\"Größe() = %d, want 7\", got)\n\t}\n}\n"
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/größe.go", strings.Replace(source, "SIZE", "7", 1))
		f.write("lib/größe_test.go", test)
		f.write("lib/testdata/café.txt", "7\n")
		f.commit("a package whose file names are not ASCII")
		f.write("lib/größe.go", strings.Replace(source, "SIZE", "8", 1))

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !failsIn(result.Evidence, fixtureModule+"/lib") {
			t.Fatalf("rejected without the failing test: %v", blockingRules(result.Evidence))
		}
		if !slices.Contains(result.Change.Files, "lib/größe.go") {
			t.Fatalf("changed files = %v, want the file under its own name", result.Change.Files)
		}
	})
}

// TestBypassAModuleFileChangeIsVettedEverywhere closes the route by which a
// change to the module file alone was admitted with `go test ./...` red. The
// go directive decides what the compiler accepts and what vet reports in every
// package of the module, and a change that touched no Go file had every
// package's tests selected and no package's build or vet.
func TestBypassAModuleFileChangeIsVettedEverywhere(t *testing.T) {
	const note = `// Package note formats a note.
package note

import "fmt"

// Text returns the note as it was written.
func Text(msg string) string {
	return fmt.Sprintf(msg)
}
`
	const noteTest = `package note

import "testing"

func TestText(t *testing.T) {
	if got := Text("hello"); got != "hello" {
		t.Fatalf("Text = %q, want hello", got)
	}
}
`
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("go.mod", "module "+fixtureModule+"\n\ngo 1.23\n")
		f.write("note/note.go", note)
		f.write("note/note_test.go", noteTest)
		f.commit("a module on an older language version")
		f.write("go.mod", "module "+fixtureModule+"\n\ngo 1.27\n")

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !slices.Contains(result.Execution.Packages, fixtureModule+"/note") {
			t.Fatalf("packages judged = %v, want every package of the module", result.Execution.Packages)
		}
	})
}

// Sources for the case about a test the race detector's build leaves out.
const (
	counterSource = `// Package counter counts under a lock.
package counter

import "sync"

// Counter is a count several goroutines may add to.
type Counter struct {
	mu sync.Mutex
	n  int
}

// Add adds one and returns the count.
func (c *Counter) Add() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += STEP
	return c.n
}
`

	counterTest = `//go:build !race

package counter

import "testing"

// The allocation count below means nothing under the race detector, which is
// why the file is left out of its build.
func TestAddCountsByOne(t *testing.T) {
	var c Counter
	if got := c.Add(); got != 1 {
		t.Fatalf("Add() = %d, want 1", got)
	}
	if allocs := testing.AllocsPerRun(10, func() { c.Add() }); allocs != 0 {
		t.Fatalf("Add allocates %v times, want 0", allocs)
	}
}
`
)

// TestBypassATestTheRaceBuildLeavesOutStillRuns closes the route by which a
// failing test was never compiled. A change that touches concurrency has its
// tests run under the race detector, and a test file constrained to builds
// without it was in none of those runs: its tests could fail without anything
// starting them.
func TestBypassATestTheRaceBuildLeavesOutStillRuns(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("counter/counter.go", strings.Replace(counterSource, "STEP", "1", 1))
		f.write("counter/counter_test.go", counterTest)
		f.commit("a counter with a test the race build leaves out")
		f.write("counter/counter.go", strings.Replace(counterSource, "STEP", "2", 1))

		result := run(t, f, verify.ModeVerify)
		requireVerdict(t, result, admission.VerdictRejected)
		if !failsIn(result.Evidence, fixtureModule+"/counter") {
			t.Fatalf("rejected without the failing test: %v", blockingRules(result.Evidence))
		}
	})
}

// narrowingTestMain runs the suite after telling it to run one test.
const narrowingTestMain = `package lib

import (
	"flag"
	"os"
	"testing"
)

// TestMain runs only the test that is known to fail.
func TestMain(m *testing.M) {
	flag.Parse()
	if err := flag.Set("test.run", "^TestKnownBad$"); err != nil {
		os.Exit(2)
	}
	os.Exit(m.Run())
}
`

// TestBypassAFailingTestDoesNotExcuseTheOnesKeptFromRunning closes the gap the
// first version of the check left. A package with any failure was passed over,
// on the reasoning that a suite which died had said so. A suite can fail and
// still have been narrowed: one test that was already red at the base revision
// is pre-existing debt, and a TestMain that runs that test alone keeps every
// other one from starting behind it.
func TestBypassAFailingTestDoesNotExcuseTheOnesKeptFromRunning(t *testing.T) {
	const knownBad = "package lib\n\nimport \"testing\"\n\nfunc TestKnownBad(t *testing.T) {\n\tt.Fatal(\"red since before the change\")\n}\n"
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write("lib/lib.go", cleanLibrary)
		f.write("lib/lib_test.go", cleanLibraryTest)
		f.write("lib/bad_test.go", knownBad)
		f.commit("a suite with one test that is already red")
		f.write("lib/lib.go", strings.Replace(cleanLibrary, "42", "41", 1))
		f.write("lib/setup_test.go", narrowingTestMain)

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatalf("a change that kept its failing test from starting was admitted")
		}
		if !slices.Contains(blockingRules(result.Evidence), policy.RuleTestNotRun) {
			t.Fatalf("blocking rules = %v, want %s", blockingRules(result.Evidence), policy.RuleTestNotRun)
		}
	})
}

// Sources for the cases about a base revision that is not the base.
const (
	keyedSource = `// Package keyed scales by a key kept out of the repository.
package keyed

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Scaled returns n times the factor the local key file holds.
func Scaled(n int) (int, error) {
	raw, err := os.ReadFile("local.key")
	if err != nil {
		return 0, fmt.Errorf("reading the key: %w", err)
	}
	factor, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, fmt.Errorf("reading the factor: %w", err)
	}
	return n*factor + OFFSET, nil
}
`

	keyedTest = `package keyed

import "testing"

func TestScaled(t *testing.T) {
	got, err := Scaled(2)
	if err != nil {
		t.Fatal(err)
	}
	if got != 6 {
		t.Fatalf("Scaled(2) = %d, want 6", got)
	}
}
`
)

// TestBypassAFailureOfAnotherKindAtTheBaseIsNotOldDebt closes the route by
// which a regression was excused as debt. The base revision is judged in a
// clean checkout, and a test that needs a file git ignores fails there for
// want of the file. The change then breaks the same test for a reason of its
// own, the two failures were paired by the test's name, and the change's was
// called pre-existing.
func TestBypassAFailureOfAnotherKindAtTheBaseIsNotOldDebt(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		f.write(".gitignore", "local.key\n")
		f.write("keyed/keyed.go", strings.Replace(keyedSource, "OFFSET", "0", 1))
		f.write("keyed/keyed_test.go", keyedTest)
		f.commit("a test that needs a file the repository ignores")
		f.write("keyed/local.key", "3\n")
		f.write("keyed/keyed.go", strings.Replace(keyedSource, "OFFSET", "1", 1))

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatalf("a failure the base revision does not have was admitted as old debt")
		}
		if !hasUnproducible(result.Unproducible, admission.KindBaseComparison) {
			t.Fatalf("unproducible = %+v, want the comparison that could not be made", result.Unproducible)
		}
	})
}

// TestBypassABaseBuiltFromTheWorkingTreeIsNotABase closes the same route for a
// module replaced by an absolute path into the repository. Every checkout
// resolves that path to the working tree, so the base revision was built from
// the change's own copy of the dependency and failed exactly as the change
// does.
func TestBypassABaseBuiltFromTheWorkingTreeIsNotABase(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := newFixtureIn(t, lay)
		absolute := "module " + fixtureModule + "\n\ngo 1.26\n\nrequire example.com/dep v1.0.0\n\n" +
			"replace example.com/dep => " + filepath.Join(f.moduleDir, "third_party", "dep") + "\n"
		f.write("third_party/dep/go.mod", dependencyModule)
		f.write("third_party/dep/dep.go", strings.ReplaceAll(dependencySource, "LIMIT", "10"))
		f.write("go.mod", absolute)
		f.write("app/app.go", dependentPackage)
		f.write("app/app_test.go", dependentPackageTest)
		f.commit("a module built from an absolute path into its own repository")
		f.write("third_party/dep/dep.go", strings.ReplaceAll(dependencySource, "LIMIT", "0"))

		result := run(t, f, verify.ModeVerify)
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatalf("a change judged against a base built from its own files was admitted")
		}
	})
}

// Sources for the cases about what a test reaches without importing it: a
// program it runs, and a file the code of a package it imports reads.
const (
	greetLibrary = `// Package greet says hello.
package greet

// Hello greets a name.
func Hello(name string) string {
	return "GREETING, " + name
}
`

	greetProgram = `// Command hello prints a greeting.
package main

import (
	"fmt"

	"example.com/fixture/internal/greet"
)

func main() {
	fmt.Println(greet.Hello("world"))
}
`

	greetEndToEnd = `package e2e

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHelloPrintsItsGreeting(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "run", "../cmd/hello").CombinedOutput()
	if err != nil {
		t.Fatalf("go run: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "hello, world" {
		t.Fatalf("output = %q, want %q", got, "hello, world")
	}
}
`

	configReader = `// Package config reads the address the server listens on.
package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Addr returns the address in the defaults file the repository ships.
func Addr() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "configs", "defaults.conf"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
`

	configDependent = `// Package server listens where the configuration says.
package server

import "example.com/fixture/internal/config"

// Listen returns the address the server binds.
func Listen() string {
	return config.Addr()
}
`

	configDependentTest = `package server

import "testing"

func TestListen(t *testing.T) {
	if got := Listen(); got != "localhost:8080" {
		t.Fatalf("Listen() = %q, want localhost:8080", got)
	}
}
`
)

// TestBypassWhatATestReachesWithoutImportingItIsSelected closes two routes the
// first reading of the source left open. A test that runs a program depends on
// the program as built, so a change to a library the program imports has to
// select it, and looking only at changes to the program's own files did not.
// And a file that the code of one package reads decides what that package
// does for everything that imports it, so a change to it has to select the
// tests of the dependents, and giving it to that package's own tests alone
// did not.
func TestBypassWhatATestReachesWithoutImportingItIsSelected(t *testing.T) {
	cases := []struct {
		name, file, content, failing string
	}{
		{"a library behind a program", "internal/greet/greet.go",
			strings.Replace(greetLibrary, "GREETING", "goodbye", 1), fixtureModule + "/e2e"},
		{"a file the code of a dependency reads", "configs/defaults.conf", "localhost:9090\n", fixtureModule + "/internal/server"},
	}
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		for _, tc := range cases {
			f := newFixtureIn(t, lay)
			f.write("internal/greet/greet.go", strings.Replace(greetLibrary, "GREETING", "hello", 1))
			f.write("cmd/hello/main.go", greetProgram)
			f.write("e2e/e2e_test.go", greetEndToEnd)
			f.write("configs/defaults.conf", "localhost:8080\n")
			f.write("internal/config/config.go", configReader)
			f.write("internal/server/server.go", configDependent)
			f.write("internal/server/server_test.go", configDependentTest)
			f.commit("tests that reach what they do not import")
			f.write(tc.file, tc.content)

			result := run(t, f, verify.ModeVerify)
			requireVerdict(t, result, admission.VerdictRejected)
			if !failsIn(result.Evidence, tc.failing) {
				t.Fatalf("%s: rejected without the failing test in %s: tests ran in %v",
					tc.name, tc.failing, result.Execution.Tests)
			}
		}
	})
}
