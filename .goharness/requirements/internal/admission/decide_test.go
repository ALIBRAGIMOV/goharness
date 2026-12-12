package admission_test

import (
	"slices"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
)

// claimStates are the four outcomes a claim can have, in the order the domain
// below indexes them.
func claimStates() []admission.ClaimState {
	return []admission.ClaimState{
		admission.ClaimPass, admission.ClaimFail, admission.ClaimInconclusive, admission.ClaimNotApplicable,
	}
}

// The verdict is a conjunction over claims. One failing claim rejects the
// change whatever the others are; with none failing, one claim without evidence
// leaves it inconclusive; only a set with neither is admitted. No number of
// passing claims outweighs a failing one, and the order of the claims does not
// matter.
//
//goharness:requirement VERDICT-IS-A-CONJUNCTION
//goharness:source docs/admission-model.md, "The requirement"
//goharness:domain a=0..3 b=0..3 c=0..3 d=0..3
func FuzzVerdictIsAConjunction(f *testing.F) {
	f.Fuzz(func(t *testing.T, a, b, c, d uint8) {
		states := claimStates()
		// The domain above names every state once; an input from outside it
		// wraps round, so the evaluator means the same thing under any search.
		state := func(i uint8) admission.ClaimState { return states[int(i)%len(states)] }
		claims := []admission.QualityClaim{
			{State: state(a)}, {State: state(b)}, {State: state(c)}, {State: state(d)},
		}
		want := admission.VerdictAdmitted
		for _, claim := range claims {
			if claim.State == admission.ClaimInconclusive {
				want = admission.VerdictInconclusive
			}
		}
		for _, claim := range claims {
			if claim.State == admission.ClaimFail {
				want = admission.VerdictRejected
			}
		}
		if got := admission.Decide(claims); got != want {
			t.Fatalf("Decide(%v) = %s, want %s", []uint8{a, b, c, d}, got, want)
		}
		reversed := slices.Clone(claims)
		slices.Reverse(reversed)
		if got := admission.Decide(reversed); got != want {
			t.Fatalf("Decide of the same claims reversed = %s, want %s", got, want)
		}
	})
}
