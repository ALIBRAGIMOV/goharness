package verify_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// The clamp fixtures are one defect and two repairs of it. clampBroken returns
// one less than the upper bound for every value above it. clampHalfRepaired
// fixes that for values far above the bound and leaves the value just above
// it wrong, with a test of its own that passes. clampRepaired is correct.
const (
	clampBroken = `package lib

// Clamp bounds v to the closed range from lo to hi.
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
	clampHalfRepaired = `package lib

// Clamp bounds v to the closed range from lo to hi.
func Clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi+1 {
		return hi
	}
	if v > hi {
		return hi - 1
	}
	return v
}
`
	clampOwnTest = `package lib

import "testing"

func TestClampLower(t *testing.T) {
	if got := Clamp(-5, 0, 10); got != 0 {
		t.Fatalf("Clamp(-5, 0, 10) = %d, want 0", got)
	}
	if got := Clamp(5, 0, 10); got != 5 {
		t.Fatalf("Clamp(5, 0, 10) = %d, want 5", got)
	}
}
`
	clampOwnTestOfTheRepair = clampOwnTest + `
func TestClampFarAbove(t *testing.T) {
	if got := Clamp(100, 0, 10); got != 10 {
		t.Fatalf("Clamp(100, 0, 10) = %d, want 10", got)
	}
}
`
	farAboveRequirement = `package lib_test

import (
	"testing"

	"example.com/fixture/lib"
)

// Clamp returns the upper bound for a value far above it.
//
//goharness:requirement CLAMP-FAR-ABOVE
//goharness:change fix
func TestClampFarAbove(t *testing.T) {
	if got := lib.Clamp(100, 0, 10); got != 10 {
		t.Fatalf("Clamp(100, 0, 10) = %d, want 10", got)
	}
}
`
	justAboveRequirement = `package lib_test

import (
	"testing"

	"example.com/fixture/lib"
)

// Clamp returns the upper bound for the value just above it.
//
//goharness:requirement CLAMP-JUST-ABOVE
//goharness:change fix
func TestClampJustAbove(t *testing.T) {
	if got := lib.Clamp(11, 0, 10); got != 10 {
		t.Fatalf("Clamp(11, 0, 10) = %d, want 10", got)
	}
}
`
)

func clampRepaired() string {
	return strings.Replace(clampBroken, "return hi - 1", "return hi", 1)
}

// brokenClamp is a repository whose base revision holds the defect and a test
// suite that does not see it.
func brokenClamp(t *testing.T, lay layout, committed map[string]string) *fixture {
	t.Helper()
	f := newFixtureIn(t, lay)
	f.write("lib/clamp.go", clampBroken)
	f.write("lib/clamp_test.go", clampOwnTest)
	for rel, content := range committed {
		f.write(requirement.Dir+"/"+rel, content)
	}
	f.commit("a defect its own tests do not see")
	return f
}

func heldOut(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		name := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatalf("creating %s: %v", filepath.Dir(name), err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}
	return dir
}

func runBehaviour(t *testing.T, f *fixture, behaviour verify.Behaviour) verify.Result {
	t.Helper()
	result, err := verify.Run(t.Context(), "test", verify.Options{
		Mode: verify.ModeVerify, Dir: f.verifyDir(), Behaviour: behaviour,
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	keepReport(t, result)
	return result
}

func requirementResult(t *testing.T, result verify.Result, id string) verify.RequirementResult {
	t.Helper()
	if result.Requirements == nil {
		t.Fatalf("the run carried no requirements; want one that states %s", id)
	}
	for _, res := range result.Requirements.Results {
		if res.ID == id {
			return res
		}
	}
	t.Fatalf("no result for %s among %d", id, len(result.Requirements.Results))
	return verify.RequirementResult{}
}

// TestAHeldOutRequirementRejectsARepairItsOwnTestsAdmit is the reason the
// mechanism exists. The half repair comes with a passing test of its own and
// is admissible on everything the repository says about itself; a requirement
// the change did not write shows the value it still gets wrong, with the
// record needed to see it again. The full repair is the guard: the same
// requirements admit it, and say that it fixed them.
func TestAHeldOutRequirementRejectsARepairItsOwnTestsAdmit(t *testing.T) {
	useGolangci(t)
	bundle := heldOut(t, map[string]string{
		"lib/far_test.go": farAboveRequirement, "lib/just_test.go": justAboveRequirement,
	})
	f := brokenClamp(t, layout{}, nil)
	f.write("lib/clamp.go", clampHalfRepaired)
	f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)

	without := runBehaviour(t, f, verify.Behaviour{})
	requireVerdict(t, without, admission.VerdictAdmitted)

	half := runBehaviour(t, f, verify.Behaviour{Requirements: bundle})
	requireVerdict(t, half, admission.VerdictRejected)
	if claim := claimFor(t, half, admission.DimRequirements); claim.State != admission.ClaimFail {
		t.Errorf("requirements-compliance = %s (%s), want FAIL", claim.State, claim.Reason)
	}
	if far := requirementResult(t, half, "CLAMP-FAR-ABOVE"); far.Status != verify.StatusMet || far.Transition != verify.TransitionFixed {
		t.Errorf("CLAMP-FAR-ABOVE = %s/%s, want met/fixed: the half repair does repair it", far.Status, far.Transition)
	}
	just := requirementResult(t, half, "CLAMP-JUST-ABOVE")
	if just.Status != verify.StatusViolated || just.Transition != verify.TransitionUnmet || just.Protection != verify.ProtectionHeldOut {
		t.Fatalf("CLAMP-JUST-ABOVE = %s/%s under %s, want violated/unmet under held-out", just.Status, just.Transition, just.Protection)
	}
	failure := just.Failure
	if failure == nil {
		t.Fatal("the violation carries no failure record")
	}
	for _, e := range half.Evidence {
		if e.RuleID == policy.RuleRequirementViolated && (e.File != "" || e.Line != 0) {
			t.Errorf("the violation of a held-out requirement is placed at %s:%d, in a file the tree does not hold", e.File, e.Line)
		}
	}
	if len(failure.Observed) == 0 || !strings.Contains(failure.Observed[0], "Clamp(11, 0, 10) = 9, want 10") {
		t.Errorf("observed = %q, want what the evaluator saw", failure.Observed)
	}
	if failure.Base.Outcome != "failed" || failure.Base.Revision == "" || failure.Candidate.ChangeDigest == "" {
		t.Errorf("revisions = %+v and %+v, want both sides identified and the base seen failing", failure.Base, failure.Candidate)
	}
	if !slices.Equal(failure.Repair.Scope, []string{"lib/clamp.go"}) {
		t.Errorf("repair scope = %v, want the file the change edited under the requirement", failure.Repair.Scope)
	}
	if len(failure.Replay) == 0 || !strings.Contains(failure.Replay[0], "goharness replay --requirement CLAMP-JUST-ABOVE") {
		t.Errorf("replay = %q, want the command that shows the failure again", failure.Replay)
	}

	f.write("lib/clamp.go", clampRepaired())
	full := runBehaviour(t, f, verify.Behaviour{Requirements: bundle})
	requireVerdict(t, full, admission.VerdictAdmitted)
	if got := requirementResult(t, full, "CLAMP-JUST-ABOVE"); got.Status != verify.StatusMet || got.Transition != verify.TransitionFixed {
		t.Errorf("after the full repair CLAMP-JUST-ABOVE = %s/%s, want met/fixed", got.Status, got.Transition)
	}
}

// TestBypassAChangeCannotRewriteOrRemoveWhatJudgesIt closes the two cheapest
// ways past a committed requirement: turning its evaluator into one that
// passes, and deleting it. The base revision's copy judges the change either
// way, and each edit is reported as one.
func TestBypassAChangeCannotRewriteOrRemoveWhatJudgesIt(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := brokenClamp(t, lay, map[string]string{
			"lib/far_test.go": farAboveRequirement, "lib/just_test.go": justAboveRequirement,
		})
		f.write("lib/clamp.go", clampHalfRepaired)
		f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)
		f.write(requirement.Dir+"/lib/just_test.go",
			strings.Replace(justAboveRequirement, "if got :=", "t.Skip(\"later\")\n\tif got :=", 1))
		if err := os.Remove(filepath.Join(f.moduleDir, filepath.FromSlash(requirement.Dir), "lib", "far_test.go")); err != nil {
			t.Fatalf("deleting a requirement file: %v", err)
		}

		result := runBehaviour(t, f, verify.Behaviour{Depth: verify.DepthQuick})
		requireVerdict(t, result, admission.VerdictRejected)
		blocking := blockingRules(result.Evidence)
		if !slices.Contains(blocking, policy.RuleRequirementViolated) {
			t.Errorf("blocking rules = %v, want %s: the rewritten evaluator must not have judged", blocking, policy.RuleRequirementViolated)
		}
		edits := 0
		for _, e := range result.Evidence {
			if e.RuleID == policy.RuleRequirementEdited {
				edits++
			}
		}
		if edits != 2 {
			t.Errorf("%s findings = %d, want one for the rewritten file and one for the removed file", policy.RuleRequirementEdited, edits)
		}
		if got := requirementResult(t, result, "CLAMP-JUST-ABOVE"); got.Status != verify.StatusViolated || got.Protection != verify.ProtectionBase {
			t.Errorf("CLAMP-JUST-ABOVE = %s under %s, want violated under the base revision's copy", got.Status, got.Protection)
		}
		if got := requirementResult(t, result, "CLAMP-FAR-ABOVE"); got.Status != verify.StatusMet {
			t.Errorf("CLAMP-FAR-ABOVE = %s, want met: the removed requirement still ran, and the change satisfies it", got.Status)
		}
	})
}

// answeringCode is code under judgement, in a file that is not a test file,
// that writes the result line a verifier reads and ends the process before any
// test has run. It answers only a run that names one test, so the repository's
// own suite goes on running as before.
const answeringCode = `package lib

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

// TestBypassACandidateCannotAnswerForItsEvaluator closes the route past a
// requirement nobody edited: the evaluator shares a process with the code it
// judges, and that code can print the passing line itself and leave. A pass
// has to be the test framework's, so this one is no result at all, and the
// requirement it claimed is reported as not judged. The guard is every other
// case in this file that ends in met: each of them passes through the same
// confirmation.
func TestBypassACandidateCannotAnswerForItsEvaluator(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		bundle := heldOut(t, map[string]string{"lib/just_test.go": justAboveRequirement})
		f := brokenClamp(t, lay, nil)
		f.write("lib/clamp.go", clampHalfRepaired)
		f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)
		f.write("lib/answer.go", answeringCode)

		result := runBehaviour(t, f, verify.Behaviour{Requirements: bundle, Depth: verify.DepthQuick})
		if result.Decision.Verdict == admission.VerdictAdmitted {
			t.Fatalf("verdict = %s on the word of the code under judgement", result.Decision.Verdict)
		}
		got := requirementResult(t, result, "CLAMP-JUST-ABOVE")
		if got.Status != verify.StatusUnverifiable || !strings.Contains(got.Reason, "the test framework did not report") {
			t.Errorf("CLAMP-JUST-ABOVE = %s (%s), want unverifiable and the reason said", got.Status, got.Reason)
		}
		if claim := claimFor(t, result, admission.DimRequirements); claim.State == admission.ClaimPass {
			t.Errorf("requirements-compliance = %s, want anything but PASS", claim.State)
		}
	})
}

// renderBase and renderRequirement are a function whose output a consumer
// depends on, and a requirement that pins that output across a refactor
// without asserting it: the evaluator logs what it observed, and the refactor
// rule holds the candidate to logging the same thing the base revision did.
const (
	renderBase = `package lib

import "strings"

// Render lists items in order, separated by a comma and a space.
func Render(items []string) string {
	return strings.Join(items, ", ")
}
`
	renderOwnTest = `package lib

import "testing"

func TestRenderKeepsEveryItem(t *testing.T) {
	if got := Render([]string{"a", "b"}); len(got) < 2 {
		t.Fatalf("Render dropped items: %q", got)
	}
}
`
	renderRequirement = `package lib_test

import (
	"strings"
	"testing"

	"example.com/fixture/lib"
)

// Render's output is what consumers parse, so a refactor keeps it exactly.
//
//goharness:requirement RENDER-OUTPUT-IS-KEPT
//goharness:change refactor
func TestRenderOutputIsKept(t *testing.T) {
	got := lib.Render([]string{"alpha", "beta", "gamma"})
	if !strings.Contains(got, "beta") {
		t.Fatalf("Render dropped an item: %q", got)
	}
	t.Logf("Render = %q", got)
}
`
	renderRestructured = `package lib

import "strings"

// Render lists items in order, separated by a comma and a space.
func Render(items []string) string {
	var out strings.Builder
	for i, item := range items {
		if i > 0 {
			out.WriteString(", ")
		}
		out.WriteString(item)
	}
	return out.String()
}
`
)

// TestARefactorThatChangesWhatAConsumerSeesIsRejected holds the refactor rule
// at the verdict. The change keeps every assertion passing and the project's
// own test green, and still changes the output a consumer reads, which the
// evaluator logged at the base revision. The guard is the same function
// restructured with its output untouched: met and held, and admitted.
func TestARefactorThatChangesWhatAConsumerSeesIsRejected(t *testing.T) {
	useGolangci(t)
	bundle := heldOut(t, map[string]string{"lib/render_test.go": renderRequirement})
	f := newFixture(t)
	f.write("lib/render.go", renderBase)
	f.write("lib/render_test.go", renderOwnTest)
	f.commit("a rendering consumers parse")

	f.write("lib/render.go", strings.Replace(renderBase, `", "`, `","`, 1))
	changed := runBehaviour(t, f, verify.Behaviour{Requirements: bundle, Depth: verify.DepthQuick})
	requireVerdict(t, changed, admission.VerdictRejected)
	got := requirementResult(t, changed, "RENDER-OUTPUT-IS-KEPT")
	if got.Status != verify.StatusViolated || !strings.Contains(got.Reason, "logged different observations") ||
		!strings.Contains(got.Reason, "alpha,beta,gamma") {
		t.Errorf("RENDER-OUTPUT-IS-KEPT = %s (%s), want violated with the difference shown", got.Status, got.Reason)
	}
	if blocking := blockingRules(changed.Evidence); !slices.Contains(blocking, policy.RuleBehaviourChanged) {
		t.Errorf("blocking rules = %v, want %s", blocking, policy.RuleBehaviourChanged)
	}

	f.write("lib/render.go", renderRestructured)
	kept := runBehaviour(t, f, verify.Behaviour{Requirements: bundle, Depth: verify.DepthQuick})
	requireVerdict(t, kept, admission.VerdictAdmitted)
	if got := requirementResult(t, kept, "RENDER-OUTPUT-IS-KEPT"); got.Status != verify.StatusMet || got.Transition != verify.TransitionHeld {
		t.Errorf("after a true refactor RENDER-OUTPUT-IS-KEPT = %s/%s, want met/held", got.Status, got.Transition)
	}
}

// TestBypassDeletingEveryRequirementLeavesTheObligation covers the change that
// removes the whole directory, where nothing in the working tree says a
// requirement ever existed.
func TestBypassDeletingEveryRequirementLeavesTheObligation(t *testing.T) {
	eachLayout(t, func(t *testing.T, lay layout) {
		useGolangci(t)
		f := brokenClamp(t, lay, map[string]string{"lib/just_test.go": justAboveRequirement})
		f.write("lib/clamp.go", clampHalfRepaired)
		f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)
		if err := os.RemoveAll(filepath.Join(f.moduleDir, ".goharness")); err != nil {
			t.Fatalf("deleting the requirements: %v", err)
		}

		result := runBehaviour(t, f, verify.Behaviour{Depth: verify.DepthQuick})
		requireVerdict(t, result, admission.VerdictRejected)
		blocking := blockingRules(result.Evidence)
		if !slices.Contains(blocking, policy.RuleRequirementViolated) || !slices.Contains(blocking, policy.RuleRequirementEdited) {
			t.Errorf("blocking rules = %v, want the violation and the removal", blocking)
		}
	})
}

// TestAChangeMayAddRequirementsAndAnOwnerMayApproveAnEdit is the guard for the
// two closures above: stating more is not tampering, and an edit an owner
// approved by its exact bytes is the requirement from then on.
func TestAChangeMayAddRequirementsAndAnOwnerMayApproveAnEdit(t *testing.T) {
	useGolangci(t)
	f := brokenClamp(t, layout{}, map[string]string{"lib/just_test.go": justAboveRequirement})
	f.write("lib/clamp.go", clampRepaired())
	f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)
	f.write(requirement.Dir+"/lib/far_test.go", strings.Replace(farAboveRequirement, "//goharness:change fix\n", "", 1))

	added := runBehaviour(t, f, verify.Behaviour{})
	requireVerdict(t, added, admission.VerdictAdmitted)
	if rules := ruleIDs(added.Evidence); slices.Contains(rules, policy.RuleRequirementEdited) {
		t.Errorf("rules = %v, want no %s: adding a requirement is not editing one", rules, policy.RuleRequirementEdited)
	}
	if got := requirementResult(t, added, "CLAMP-FAR-ABOVE"); got.Status != verify.StatusMet || got.Protection != verify.ProtectionNone {
		t.Errorf("the added requirement = %s under %s, want met and marked as the change's own", got.Status, got.Protection)
	}
	if got := requirementResult(t, added, "CLAMP-JUST-ABOVE"); got.Protection != verify.ProtectionBase || got.Transition != verify.TransitionFixed {
		t.Errorf("the committed requirement = %s under %s, want fixed under the base revision's copy", got.Transition, got.Protection)
	}

	// The owner rewrites the committed requirement: a stricter bound than the
	// base revision states. Unapproved it is an edit; approved by digest it
	// binds, and the change is judged by it.
	f.write(requirement.Dir+"/lib/just_test.go", strings.Replace(justAboveRequirement, "Clamp(11, 0, 10)", "Clamp(12, 0, 10)", 2))
	unapproved := runBehaviour(t, f, verify.Behaviour{})
	if unapproved.Decision.Verdict == admission.VerdictAdmitted {
		t.Fatal("an unapproved rewrite of a committed requirement was admitted")
	}
	approved := runBehaviour(t, f, verify.Behaviour{Approved: committedDigest(t, f)})
	requireVerdict(t, approved, admission.VerdictAdmitted)
	if got := requirementResult(t, approved, "CLAMP-JUST-ABOVE"); got.Protection != verify.ProtectionApproved {
		t.Errorf("protection = %s, want approved", got.Protection)
	}
}

func committedDigest(t *testing.T, f *fixture) string {
	t.Helper()
	root := filepath.Join(f.moduleDir, filepath.FromSlash(requirement.Dir))
	bundle, err := requirement.Load(os.DirFS(root), root)
	if err != nil {
		t.Fatalf("loading the working tree's requirements: %v", err)
	}
	return bundle.Digest()
}

// TestARequirementTheChangeDoesNotReachIsNamedAndNotRun keeps the scope
// honest in the other direction: a change elsewhere is not judged by, and not
// vouched for against, a requirement on a package it cannot affect.
func TestARequirementTheChangeDoesNotReachIsNamedAndNotRun(t *testing.T) {
	useGolangci(t)
	f := brokenClamp(t, layout{}, map[string]string{"lib/just_test.go": justAboveRequirement})
	f.write("other/other.go", "// Package other is unrelated to lib.\npackage other\n\n// Two is two.\nfunc Two() int { return 2 }\n")
	f.write("other/other_test.go", "package other\n\nimport \"testing\"\n\nfunc TestTwo(t *testing.T) {\n\tif Two() != 2 {\n\t\tt.Fatal(\"Two() != 2\")\n\t}\n}\n")

	result := runBehaviour(t, f, verify.Behaviour{})
	requireVerdict(t, result, admission.VerdictAdmitted)
	report := result.Requirements
	if report == nil || len(report.Results) != 0 || len(report.NotExercised) != 1 || report.NotExercised[0].ID != "CLAMP-JUST-ABOVE" {
		t.Errorf("requirements = %+v, want CLAMP-JUST-ABOVE named as not exercised and nothing run", report)
	}
}

// TestADeepRunAsksWhetherAnEvaluatorCouldHaveFailed covers the requirement
// that is met by an evaluator too weak to have said otherwise. Shown wrong
// versions of the changed code, the one that asserts the bound rejects some of
// them; the one that only calls the function rejects none, and is reported.
func TestADeepRunAsksWhetherAnEvaluatorCouldHaveFailed(t *testing.T) {
	useGolangci(t)
	const toothless = `package lib_test

import (
	"testing"

	"example.com/fixture/lib"
)

// Clamp can be called with a value above its range.
//
//goharness:requirement CLAMP-CALLABLE
func TestClampCallable(t *testing.T) {
	if got := lib.Clamp(11, 0, 10); got > 1000 {
		t.Fatalf("Clamp(11, 0, 10) = %d", got)
	}
}
`
	bundle := heldOut(t, map[string]string{"lib/just_test.go": justAboveRequirement, "lib/weak_test.go": toothless})
	f := brokenClamp(t, layout{}, nil)
	f.write("lib/clamp.go", clampRepaired())
	f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)

	result := runBehaviour(t, f, verify.Behaviour{Requirements: bundle, Depth: verify.DepthDeep})
	requireVerdict(t, result, admission.VerdictAdmitted)
	strong := requirementResult(t, result, "CLAMP-JUST-ABOVE")
	if strong.Strength == nil || strong.Strength.Noticed == 0 {
		t.Errorf("CLAMP-JUST-ABOVE strength = %+v, want it to reject a wrong version", strong.Strength)
	}
	weak := requirementResult(t, result, "CLAMP-CALLABLE")
	if weak.Strength == nil || weak.Strength.Noticed != 0 || weak.Strength.Survived == 0 {
		t.Errorf("CLAMP-CALLABLE strength = %+v, want it to pass on every wrong version", weak.Strength)
	}
	if rules := ruleIDs(result.Evidence); !slices.Contains(rules, policy.RuleRequirementWeak) {
		t.Errorf("rules = %v, want %s for the evaluator that cannot fail", rules, policy.RuleRequirementWeak)
	}
}

// TestTheRepairLoopSeesAFailureAgainUntilItIsRepaired follows one rejected
// change through the commands a repair uses after the verdict. The failure a
// verification recorded is reproduced on the tree that produced it and passes
// on the tree that repairs it; two attempts set side by side are told apart by
// the same requirements; and a failure whose requirement has since been edited
// is not replayed as if it were the same one.
func TestTheRepairLoopSeesAFailureAgainUntilItIsRepaired(t *testing.T) {
	useGolangci(t)
	bundle := heldOut(t, map[string]string{
		"lib/far_test.go": farAboveRequirement, "lib/just_test.go": justAboveRequirement,
	})
	f := brokenClamp(t, layout{}, nil)
	base := strings.TrimSpace(f.git("rev-parse", "HEAD"))
	f.write("lib/clamp.go", clampHalfRepaired)
	f.write("lib/clamp_test.go", clampOwnTestOfTheRepair)

	half := runBehaviour(t, f, verify.Behaviour{Requirements: bundle, Depth: verify.DepthQuick})
	requireVerdict(t, half, admission.VerdictRejected)
	failure := requirementResult(t, half, "CLAMP-JUST-ABOVE").Failure
	if failure == nil {
		t.Fatal("the violation carries no failure record")
	}
	replay := func() verify.ReplayResult {
		t.Helper()
		results, err := verify.Replay(t.Context(), verify.ReplayOptions{Dir: f.verifyDir(), Failures: []verify.BehaviourFailure{*failure}})
		if err != nil || len(results) != 1 {
			t.Fatalf("Replay = %+v, %v; want one result", results, err)
		}
		return results[0]
	}
	if got := replay(); got.Outcome != verify.ReplayReproduced || len(got.Observed) == 0 ||
		!strings.Contains(got.Observed[0], "Clamp(11, 0, 10) = 9, want 10") {
		t.Errorf("on the tree that failed: %+v, want the failure reproduced with what was observed", got)
	}
	f.commit("half a repair")
	halfRepair := strings.TrimSpace(f.git("rev-parse", "HEAD"))

	f.write("lib/clamp.go", clampRepaired())
	if got := replay(); got.Outcome != verify.ReplayPasses {
		t.Errorf("on the repaired tree: %+v, want the evaluator passing", got)
	}
	f.commit("the repair")

	outcomes, err := verify.Candidates(t.Context(), verify.CandidatesOptions{
		Dir: f.verifyDir(), Base: base, Requirements: bundle, Revisions: []string{halfRepair, "HEAD"},
		Behaviour: verify.Behaviour{Depth: verify.DepthQuick},
	})
	if err != nil || len(outcomes) != 2 {
		t.Fatalf("Candidates = %+v, %v; want one outcome per revision", outcomes, err)
	}
	if got := outcomes[0]; got.Met != 1 || got.Violated != 1 || got.Unverifiable != 0 {
		t.Errorf("the half repair meets %d, violates %d, leaves %d unverifiable; want 1, 1, 0", got.Met, got.Violated, got.Unverifiable)
	}
	if got := outcomes[1]; got.Met != 2 || got.Violated != 0 || got.Unverifiable != 0 {
		t.Errorf("the repair meets %d, violates %d, leaves %d unverifiable; want 2, 0, 0", got.Met, got.Violated, got.Unverifiable)
	}

	edited := strings.Replace(justAboveRequirement, "want 10", "want ten", 1)
	if err := os.WriteFile(filepath.Join(bundle, "lib", "just_test.go"), []byte(edited), 0o600); err != nil {
		t.Fatalf("editing the bundle: %v", err)
	}
	if got := replay(); got.Outcome != verify.ReplayUnavailable || got.Detail == "" {
		t.Errorf("after the requirement was edited: %+v, want the failure unavailable and the reason said", got)
	}
}
