package verify

import (
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

func outcome(state evaluate.State, runs, failures int) *evaluate.Outcome {
	return &evaluate.Outcome{State: state, Runs: runs, Failures: failures}
}

// TestJudgeReadsTheBaseRevisionOnlyForWhatItCanSay is the whole decision
// table: the candidate's outcome decides whether a requirement holds, and the
// base revision's decides what the change did and whether a declared
// expectation of it was shown.
func TestJudgeReadsTheBaseRevisionOnlyForWhatItCanSay(t *testing.T) {
	passed, failed := outcome(evaluate.Passed, 3, 0), outcome(evaluate.Failed, 3, 3)
	unbuilt := &evaluate.Outcome{State: evaluate.Unbuilt, Detail: "# example.com/lib [example.com/lib.test]\nlib/x_test.go:9:6: undefined: lib.Halve"}
	wavering := outcome(evaluate.Intermittent, 3, 1)
	cases := []struct {
		name       string
		change     requirement.Change
		head, base *evaluate.Outcome
		status     string
		transition string
		reason     string
	}{
		{"met with no base to compare", "", passed, nil, StatusMet, "", ""},
		{"held", "", passed, passed, StatusMet, TransitionHeld, ""},
		{"fixed without being declared a fix", "", passed, failed, StatusMet, TransitionFixed, ""},
		{"new where the base cannot build it", requirement.ChangeFeature, passed, unbuilt, StatusMet, TransitionNew, ""},
		{"regressed", "", failed, passed, StatusViolated, TransitionRegressed, "introduced the failure"},
		{"unmet before and after", "", failed, failed, StatusViolated, TransitionUnmet, "predates the change"},
		{"violated with no base", "", failed, nil, StatusViolated, "", "failed 3 of 3"},

		{"a fix that was red and is green", requirement.ChangeFix, passed, failed, StatusMet, TransitionFixed, ""},
		{"a fix the base already satisfies", requirement.ChangeFix, passed, passed, StatusUnverifiable, "", "already satisfies it"},
		{"a fix that never built at base", requirement.ChangeFix, passed, unbuilt, StatusUnverifiable, "", "a feature"},
		{"a fix with no base", requirement.ChangeFix, passed, nil, StatusUnverifiable, "", "no base revision"},
		{"a fix whose base wavers", requirement.ChangeFix, passed, wavering, StatusUnverifiable, "", "no steady failure"},

		{"a refactor the base does not satisfy", requirement.ChangeRefactor, passed, failed, StatusUnverifiable, "", "no approved behaviour"},
		{"a refactor with no base", requirement.ChangeRefactor, passed, nil, StatusUnverifiable, "", "no base revision"},

		{"wavering where the base is steady", "", wavering, passed, StatusViolated, TransitionRegressed, "failed 1 of 3"},
		{"wavering where the base wavers too", "", wavering, wavering, StatusUnverifiable, "", "nothing steadier"},
		{"wavering with no base", "", wavering, nil, StatusUnverifiable, "", "nothing steadier"},

		{"does not build against the candidate", "", unbuilt, passed, StatusUnverifiable, "", "candidate: lib/x_test.go:9:6: undefined: lib.Halve"},
		{"skips itself", "", &evaluate.Outcome{State: evaluate.Skipped, Detail: "skipped itself"}, passed, StatusUnverifiable, "", "skipped itself"},
		{"a pass the framework did not report", "", &evaluate.Outcome{State: evaluate.Unconfirmed}, failed, StatusUnverifiable, "", "the test framework did not report"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(requirement.Requirement{ID: "R", Change: tc.change}, *tc.head, tc.base)
			if got.status != tc.status || got.transition != tc.transition {
				t.Errorf("judge = %s/%q, want %s/%q (%s)", got.status, got.transition, tc.status, tc.transition, got.reason)
			}
			if !strings.Contains(got.reason, tc.reason) {
				t.Errorf("reason = %q, want it to say %q", got.reason, tc.reason)
			}
			if tc.status == StatusViolated && got.rule != policy.RuleRequirementViolated {
				t.Errorf("rule = %q, want %s", got.rule, policy.RuleRequirementViolated)
			}
		})
	}
}

// TestARefactorThatLogsSomethingElseIsNotOne covers the one violation that has
// no failing run behind it: both revisions pass, and what they observed
// differs.
func TestARefactorThatLogsSomethingElseIsNotOne(t *testing.T) {
	req := requirement.Requirement{ID: "R", Change: requirement.ChangeRefactor}
	base := &evaluate.Outcome{State: evaluate.Passed, Runs: 1, Transcript: "x_test.go:9: total=10\nx_test.go:10: err=<nil>"}
	same := evaluate.Outcome{State: evaluate.Passed, Runs: 1, Transcript: base.Transcript}
	if got := judge(req, same, base); got.status != StatusMet || got.transition != TransitionHeld {
		t.Errorf("identical transcripts = %s/%s, want met/held", got.status, got.transition)
	}
	moved := evaluate.Outcome{State: evaluate.Passed, Runs: 1, Transcript: "x_test.go:9: total=10\nx_test.go:10: err=EOF"}
	got := judge(req, moved, base)
	if got.status != StatusViolated || got.rule != policy.RuleBehaviourChanged {
		t.Fatalf("a moved transcript = %s under %q, want violated under %s", got.status, got.rule, policy.RuleBehaviourChanged)
	}
	if !strings.Contains(got.reason, "line 2") || !strings.Contains(got.reason, "err=EOF") {
		t.Errorf("reason = %q, want the first line that differs and what it became", got.reason)
	}
}

func TestDepthBuysMoreAndNeverLess(t *testing.T) {
	quick := Behaviour{Depth: DepthQuick}.effort(ModeVerify)
	standard := Behaviour{}.effort(ModeVerify)
	deep := Behaviour{Depth: DepthDeep}.effort(ModeVerify)
	if quick.repeats != 1 || !quick.budget.IsZero() {
		t.Errorf("quick = %+v, want one run and no exploration", quick)
	}
	if standard.repeats <= quick.repeats || standard.budget.IsZero() || !standard.budget.Reproducible() || standard.workers != 1 {
		t.Errorf("standard = %+v, want repeats, one seed and a count budget two runs spend identically", standard)
	}
	if deep.repeats <= standard.repeats || deep.budget.Executions <= standard.budget.Executions || !deep.exhaustive {
		t.Errorf("deep = %+v, want more of everything standard has", deep)
	}
	if got := (Behaviour{}).depthFor(ModeFast); got != DepthQuick {
		t.Errorf("fast defaults to %s, want quick: it is not an admission gate", got)
	}
	overridden := Behaviour{Budget: requirement.Budget{Executions: 7}, BudgetSet: true, Workers: 3}.effort(ModeVerify)
	if overridden.budget.Executions != 7 || overridden.workers != 3 {
		t.Errorf("explicit budget and workers = %+v, want them to replace the depth's", overridden)
	}
}
