package report_test

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

func behaviouralResult() verify.Result {
	r := sampleResult()
	r.Requirements = &verify.RequirementsReport{
		Depth: "standard",
		Bundles: []verify.RequirementBundle{{
			Origin: "flag", Location: "/held/out", Digest: "sha256:0123456789abcdef0123", Protection: verify.ProtectionHeldOut, Requirements: 3,
		}},
		Results: []verify.RequirementResult{
			{
				ID: "A-MET", Statement: "A holds.", Status: verify.StatusMet, Transition: verify.TransitionFixed,
				Assurance: verify.AssuranceObserved, Head: verify.Observation{State: "passed", Runs: 3},
			},
			{
				ID: "B-BROKEN", Statement: "B holds.", Status: verify.StatusViolated, Reason: "failed 3 of 3 run(s) on the candidate",
				Head: verify.Observation{State: "failed", Runs: 3, Failures: 3, Class: "assertion"},
				Failure: &verify.BehaviourFailure{
					Schema: verify.FailureSchemaID, Requirement: "B-BROKEN", Classification: "assertion",
					Observed: []string{"b_test.go:9: got 2, want 1"},
					Replay:   []string{"goharness replay --requirement B-BROKEN REPORT.json"},
					Repair:   verify.FailureRepair{Scope: []string{"lib/b.go"}},
				},
			},
			{ID: "C-OPEN", Statement: "C holds.", Status: verify.StatusUnverifiable, Reason: "its evaluator skipped itself"},
			{
				ID: "D-TABLE", Statement: "D holds on its table.", Status: verify.StatusMet, Assurance: verify.AssuranceExhaustive,
				Head: verify.Observation{State: "passed", Runs: 2}, Bounds: verify.RequirementBounds{Inputs: 24, Domain: "s=0..3"},
			},
		},
		NotExercised: []verify.RequirementSkipped{{ID: "E-FAR", Target: "other", Reason: "the change does not reach other"}},
	}
	return r
}

// TestBehaviourSectionListsTheWorkFirstAndCountsEveryRequirement holds the
// shape an agent reads: one complete record per broken requirement on its own
// list, every requirement in exactly one count, and a statement of what the
// verdict rests on.
func TestBehaviourSectionListsTheWorkFirstAndCountsEveryRequirement(t *testing.T) {
	t.Parallel()
	doc := report.Build("test", behaviouralResult())
	b := doc.Behaviour
	if len(b.Failures) != 1 || b.Failures[0].Requirement != "B-BROKEN" || b.Failures[0].Replay[0] == "" {
		t.Fatalf("failures = %+v, want the one record with its replay command", b.Failures)
	}
	want := report.BehaviourSummary{Exercised: 4, Met: 2, Violated: 1, Unverifiable: 1, NotExercised: 1}
	if b.Summary != want {
		t.Errorf("summary = %+v, want %+v", b.Summary, want)
	}
	if !strings.Contains(b.Statement, "4 protected requirement(s) exercised") || !strings.Contains(b.Statement, "no further") {
		t.Errorf("statement = %q, want the counts and the limit of what met means", b.Statement)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(encoded, []byte(`"goharness.failure/v1"`)) != 1 {
		t.Errorf("the failure record appears %d times in the document, want once",
			bytes.Count(encoded, []byte(`"goharness.failure/v1"`)))
	}
}

func TestARunWithoutRequirementsSaysWhatItsVerdictRestsOn(t *testing.T) {
	t.Parallel()
	doc := report.Build("test", sampleResult())
	if !strings.Contains(doc.Behaviour.Statement, "no protected behavioural requirement was supplied") {
		t.Errorf("statement = %q, want it to say no requirement was supplied", doc.Behaviour.Statement)
	}
	if doc.Behaviour.Failures == nil || doc.Behaviour.Requirements == nil || doc.Behaviour.Drift.Modified == nil {
		t.Errorf("behaviour = %+v, want empty arrays and never null", doc.Behaviour)
	}
	var text bytes.Buffer
	if err := report.WriteText(&text, "test", sampleResult()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "behaviour: no protected behavioural requirement was supplied") {
		t.Errorf("the text report does not say the verdict rests on nothing independent:\n%s", text.String())
	}
}

func TestTextReportShowsABrokenRequirementWithItsReplay(t *testing.T) {
	t.Parallel()
	var text bytes.Buffer
	if err := report.WriteText(&text, "test", behaviouralResult()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"VIOLATED     B-BROKEN", "observed: b_test.go:9: got 2, want 1", "repair:   lib/b.go",
		"replay:   goharness replay --requirement B-BROKEN REPORT.json",
		"met          A-MET  fixed; observed, 3 run(s)",
		"met          D-TABLE  exhaustive, all 24 input(s) of the declared domain",
		"unverifiable C-OPEN  its evaluator skipped itself",
		"not run      E-FAR", "held-out, sha256:0123456789ab",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text report lacks %q:\n%s", want, text.String())
		}
	}
}
