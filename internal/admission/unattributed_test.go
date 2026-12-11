package admission_test

import (
	"slices"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
)

// TestAnUnattributedFindingLeavesItsClaimOpen holds the middle state: a
// required finding nobody could attribute neither fails its claim nor passes
// it, and a violation beside it still fails the claim.
func TestAnUnattributedFindingLeavesItsClaimOpen(t *testing.T) {
	t.Parallel()
	plan := basePlan(t)
	unattributed := evidence.Evidence{
		RuleID: policy.RuleVet, Fingerprint: "aaaa", State: evidence.StateUnattributed,
		Classification: evidence.ClassificationRequired,
	}
	blocksNew := func(e evidence.Evidence) bool { return e.State == evidence.StateNew }

	open := admission.EvaluateClaims(admission.ClaimInput{
		Plan: plan, Produced: kinds(plan), Blocking: blocksNew,
		Evidence: []evidence.Evidence{unattributed},
	})
	if got := admission.Decide(open); got != admission.VerdictInconclusive {
		t.Fatalf("verdict with one unattributed required finding = %s, want INCONCLUSIVE", got)
	}
	correctness := claimOf(t, open, admission.DimCorrectness)
	if correctness.State != admission.ClaimInconclusive ||
		!slices.Contains(correctness.MissingEvidence, admission.KindBaseComparison) {
		t.Errorf("correctness = %s missing %v, want INCONCLUSIVE on %s",
			correctness.State, correctness.MissingEvidence, admission.KindBaseComparison)
	}

	advisory := unattributed
	advisory.Classification = evidence.ClassificationAdvisory
	settled := admission.EvaluateClaims(admission.ClaimInput{
		Plan: plan, Produced: kinds(plan), Blocking: blocksNew,
		Evidence: []evidence.Evidence{advisory},
	})
	if got := admission.Decide(settled); got != admission.VerdictAdmitted {
		t.Errorf("verdict with one unattributed advisory finding = %s, want ADMITTED: advisory never decides", got)
	}

	violation := evidence.Evidence{
		RuleID: policy.RuleVet, Fingerprint: "bbbb", State: evidence.StateNew,
		Classification: evidence.ClassificationRequired,
	}
	failed := admission.EvaluateClaims(admission.ClaimInput{
		Plan: plan, Produced: kinds(plan), Blocking: blocksNew,
		Evidence: []evidence.Evidence{unattributed, violation},
	})
	if got := claimOf(t, failed, admission.DimCorrectness).State; got != admission.ClaimFail {
		t.Errorf("correctness with a new violation beside an unattributed finding = %s, want FAIL", got)
	}
}

func claimOf(t *testing.T, claims []admission.QualityClaim, dim admission.Dimension) admission.QualityClaim {
	t.Helper()
	for _, claim := range claims {
		if claim.Dimension == dim {
			return claim
		}
	}
	t.Fatalf("no claim for %s", dim)
	return admission.QualityClaim{}
}

// TestAPlanWithABaseAlwaysNeedsTheComparison pins what keeps a run whose base
// could not be judged from being admitted: whatever the change touches, a plan
// with a base holds an obligation that only a completed comparison produces.
func TestAPlanWithABaseAlwaysNeedsTheComparison(t *testing.T) {
	t.Parallel()
	plan := admission.BuildPlan(admission.PlanInput{BaseAvailable: true, HasDiff: true})
	needsBase := slices.ContainsFunc(plan.Checks, func(c admission.PlannedCheck) bool {
		return c.NeedsBase && slices.Contains(c.Produces, admission.KindMaintainDelta)
	})
	if !needsBase {
		t.Fatalf("a plan with a base plans no check that needs it for %s: %v",
			admission.KindMaintainDelta, plan.CheckIDs())
	}
}
