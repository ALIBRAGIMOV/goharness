package verify

import (
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
)

func TestWithoutABaseOnlyTheChangesOwnLinesAreNew(t *testing.T) {
	t.Parallel()
	required, advisory := evidence.ClassificationRequired, evidence.ClassificationAdvisory
	out := withoutABase(runOutput{Evidence: []evidence.Evidence{
		{RuleID: "a", Origin: evidence.OriginAddedLine, Classification: required},
		{RuleID: "b", Origin: evidence.OriginUnscoped, Classification: required},
		{RuleID: "c", Origin: evidence.OriginChangedFile, Classification: required},
		{RuleID: "d", Origin: evidence.OriginChangedPackage, Classification: required},
		{RuleID: "e", Origin: evidence.OriginUntouched, Classification: advisory},
		{RuleID: "f", Origin: evidence.OriginUntouched, Classification: required, State: evidence.StateNew},
	}})

	want := map[string]evidence.State{
		"a": evidence.StateNew, "b": evidence.StateNew,
		"c": evidence.StateUnattributed, "d": evidence.StateUnattributed, "e": evidence.StateUnattributed,
		"f": evidence.StateNew,
	}
	for _, e := range out.Evidence {
		if e.State != want[e.RuleID] {
			t.Errorf("withoutABase left %s (%s) as %q, want %q", e.RuleID, e.Origin, e.State, want[e.RuleID])
		}
		if blocks := Blocking(e); blocks != (want[e.RuleID] == evidence.StateNew) {
			t.Errorf("Blocking(%s in state %q) = %t, want only what the change wrote to block", e.RuleID, e.State, blocks)
		}
	}
	if len(out.Unproducible) != 1 || out.Unproducible[0].Kind != admission.KindBaseComparison {
		t.Fatalf("withoutABase unproducible = %+v, want one %s entry", out.Unproducible, admission.KindBaseComparison)
	}

	clean := withoutABase(runOutput{Evidence: []evidence.Evidence{
		{RuleID: "e", Origin: evidence.OriginUntouched, Classification: advisory},
	}})
	if len(clean.Unproducible) != 0 {
		t.Errorf("withoutABase unproducible = %+v, want none: no required finding was left unattributed", clean.Unproducible)
	}
}
