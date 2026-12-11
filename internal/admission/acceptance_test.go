package admission_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
)

func TestParseContractReadsAcceptanceTests(t *testing.T) {
	t.Parallel()
	contract, err := admission.ParseContract([]byte(
		"goal: refunds are idempotent\nacceptance:\n  - internal/billing TestRefundIsIdempotent\n  - . TestRoot\n"),
		admission.ContractFromFile)
	if err != nil {
		t.Fatalf("ParseContract: %v", err)
	}
	want := []admission.AcceptanceTest{
		{Package: "internal/billing", Test: "TestRefundIsIdempotent"},
		{Package: ".", Test: "TestRoot"},
	}
	if !slices.Equal(contract.Acceptance, want) {
		t.Errorf("ParseContract acceptance = %+v, want %+v", contract.Acceptance, want)
	}
}

func TestParseContractRejectsAMalformedAcceptanceEntry(t *testing.T) {
	t.Parallel()
	for name, entry := range map[string]string{
		"a test with no package":         "TestRefund",
		"a package outside the module":   "../other TestRefund",
		"an absolute package":            "/srv/app TestRefund",
		"a name go test would not run":   "internal/billing Testrefund",
		"a benchmark":                    "internal/billing BenchmarkRefund",
		"a subtest":                      "internal/billing TestRefund/twice",
		"a third field":                  "internal/billing TestRefund extra",
		"a name that is not a test name": "internal/billing refund",
	} {
		_, err := admission.ParseContract([]byte("acceptance:\n  - "+entry+"\n"), admission.ContractFromFile)
		if err == nil || !strings.Contains(err.Error(), "acceptance") {
			t.Errorf("ParseContract with %s (%q) = %v, want an error about the acceptance entry", name, entry, err)
		}
	}
}

// TestAcceptanceBindsFromEitherCopy holds the one direction a contract may
// speak in: a working tree can add a test, and can never remove one the base
// revision committed, whether it rewrites the list or deletes the file.
func TestAcceptanceBindsFromEitherCopy(t *testing.T) {
	t.Parallel()
	committed := admission.AcceptanceTest{Package: "internal/billing", Test: "TestRefundIsIdempotent"}
	added := admission.AcceptanceTest{Package: "internal/api", Test: "TestRefundEndpoint"}
	base := admission.TaskContract{Source: admission.ContractFromBase, Acceptance: []admission.AcceptanceTest{committed}}

	for name, head := range map[string]admission.TaskContract{
		"a working tree that names another test": {
			Source: admission.ContractFromFile, Acceptance: []admission.AcceptanceTest{added},
		},
		"a working tree that repeats the committed test and adds one": {
			Source: admission.ContractFromFile, Acceptance: []admission.AcceptanceTest{added, committed},
		},
	} {
		got := admission.Merge(base, head).Acceptance
		want := []admission.AcceptanceTest{added, {Package: committed.Package, Test: committed.Test, Committed: true}}
		if !slices.Equal(got, want) {
			t.Errorf("Merge with %s gave acceptance %+v, want %+v", name, got, want)
		}
	}

	deleted := admission.Merge(base, admission.TaskContract{Source: admission.ContractFromDefault}).Acceptance
	if len(deleted) != 1 || !deleted[0].Committed || deleted[0].Test != committed.Test {
		t.Errorf("Merge with the contract deleted gave acceptance %+v, want the committed test still in force", deleted)
	}
}

func TestAcceptanceTestsActivateRequirementsCompliance(t *testing.T) {
	t.Parallel()
	plan := admission.BuildPlan(admission.PlanInput{Contract: admission.TaskContract{
		Acceptance: []admission.AcceptanceTest{{Package: ".", Test: "TestRoot"}},
	}})
	obligations := plan.ObligationsFor(admission.DimRequirements)
	if len(obligations) != 1 || obligations[0].Kind != admission.KindAcceptance {
		t.Fatalf("requirements obligations = %+v, want %s alone", obligations, admission.KindAcceptance)
	}
	if !slices.Contains(plan.CheckIDs(), admission.ProducerAcceptance) {
		t.Errorf("planned checks = %v, want %s among them", plan.CheckIDs(), admission.ProducerAcceptance)
	}
	if bare := admission.BuildPlan(admission.PlanInput{}); bare.AppliesTo(admission.DimRequirements) {
		t.Errorf("a contract that names no test still activates requirements-compliance: %+v",
			bare.ObligationsFor(admission.DimRequirements))
	}
}
