package verify

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// runAcceptance runs the tests the task contract names and discharges the
// acceptance obligation only when every one of them ran and passed.
//
// A test that does not pass is missing evidence and not a finding. The rest of
// the gate says whether the change is safe to admit; this says whether the
// task it was made for is done, and an unfinished task is not a defect in the
// code. It also has to hold for a test that already failed at the base
// revision, which is how a requirement is written down before the work starts:
// as a finding that failure would be pre-existing debt and would not block.
func (t *target) runAcceptance(ctx context.Context) (checkResult, error) {
	if t.isBase {
		return checkResult{}, nil
	}
	byPackage := map[string][]string{}
	for _, test := range t.contract.Acceptance {
		byPackage[test.Package] = append(byPackage[test.Package], test.Test)
	}
	var unmet []string
	for _, dir := range slices.Sorted(maps.Keys(byPackage)) {
		names := byPackage[dir]
		slices.Sort(names)
		outcomes, err := tool.RunNamedTests(ctx, t.engine.Runner, t.root, "./"+dir, names)
		if err != nil {
			return checkResult{}, err
		}
		for _, name := range names {
			if reason, failed := acceptanceGap(outcomes[name]); failed {
				unmet = append(unmet, dir+" "+name+" "+reason)
			}
		}
	}
	if len(unmet) == 0 {
		return checkResult{}, nil
	}
	return checkResult{unproducible: []admission.Unproducible{{
		Kind: admission.KindAcceptance,
		Reason: fmt.Sprintf("%d of %d acceptance test(s) did not pass: %s",
			len(unmet), len(t.contract.Acceptance), strings.Join(unmet, "; ")),
		Remedy: "make the named tests pass; an entry leaves the contract only in a commit a person makes before the change",
	}}}, nil
}

// acceptanceGap says why one named test does not count as passed.
func acceptanceGap(result tool.NamedTest) (string, bool) {
	switch result.State {
	case tool.TestPassed:
		return "", false
	case tool.TestFailed:
		return "failed: " + firstMeaningfulLine(result.Output), true
	case tool.TestSkipped:
		return "was skipped, so it accepted nothing", true
	case tool.TestUnbuilt:
		return "did not run: the tests of its package do not build", true
	default:
		return "did not run: no test of that name is in the build", true
	}
}
