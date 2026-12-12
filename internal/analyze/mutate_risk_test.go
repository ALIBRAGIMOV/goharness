package analyze_test

import (
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
)

const boundaryService = `package svc

import (
	"context"
	"errors"
	"net/http"
)

type store interface {
	Save(ctx context.Context, v string) error
}

// Fetch reads a URL and records that it did.
func Fetch(ctx context.Context, client *http.Client, s store, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	if cerr := context.Cause(ctx); cerr != nil {
		return 0, cerr
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}
	if errors.Is(err, context.Canceled) {
		return 0, err
	}
	s.Save(ctx, url)
	return resp.StatusCode, nil
}

// Name has nothing an operator can change.
func Name() string {
	return "svc"
}
`

func boundaryMutants(t *testing.T, faults bool) analyze.MutantSet {
	t.Helper()
	dir := t.TempDir()
	writeSource(t, dir, "svc/svc.go", boundaryService)
	set, err := analyze.GenerateMutants(t.Context(), os.DirFS(dir), []analyze.FunctionTarget{
		{Package: "svc", File: "svc/svc.go", Name: "Fetch"},
		{Package: "svc", File: "svc/svc.go", Name: "Name"},
	}, analyze.MutantOptions{Faults: faults})
	if err != nil {
		t.Fatalf("GenerateMutants: %v", err)
	}
	return set
}

func operatorsOf(set analyze.MutantSet) []string {
	var out []string
	for _, m := range set.Mutants {
		if !slices.Contains(out, m.Operator) {
			out = append(out, m.Operator)
		}
	}
	slices.Sort(out)
	return out
}

// TestGuardOperatorsDisableWhatHandlesFailureAndCancellation holds the
// operators that are always on: beside the comparison flips, each branch that
// exists for an error or a cancellation is offered with the branch disabled,
// which is the mutant only a test of that path can kill.
func TestGuardOperatorsDisableWhatHandlesFailureAndCancellation(t *testing.T) {
	t.Parallel()
	set := boundaryMutants(t, false)
	got := operatorsOf(set)
	want := []string{"cancellation-case", "cancellation-check", "error-branch", "error-return", "relational"}
	if !slices.Equal(got, want) {
		t.Fatalf("operators = %v, want %v", got, want)
	}
	if set.Unmutated != 1 {
		t.Errorf("unmutated targets = %d, want the one function no operator can change", set.Unmutated)
	}
	for _, m := range set.Mutants {
		if m.Fault || m.Support != nil {
			t.Errorf("%s at line %d is a fault or needs support, with faults off", m.Operator, m.Line)
		}
		switch m.Operator {
		case "cancellation-check":
			if !strings.Contains(string(m.Source), "(cerr := context.Cause(ctx); cerr != nil) && false") &&
				!strings.Contains(string(m.Source), "cerr := context.Cause(ctx); (cerr != nil) && false") {
				t.Errorf("cancellation-check did not keep the condition and falsify it:\n%s", m.Source)
			}
		case "cancellation-case":
			if !strings.Contains(string(m.Source), "case <-(<-chan struct{})(nil):") {
				t.Errorf("cancellation-case did not replace the Done channel:\n%s", m.Source)
			}
		}
	}
}

// TestFaultOperatorsInjectFailuresAtBoundaries holds the operators a deep run
// adds: the code is unchanged and what it calls fails, answers 503, is
// performed twice, or is handed a cancelled context.
func TestFaultOperatorsInjectFailuresAtBoundaries(t *testing.T) {
	t.Parallel()
	set := boundaryMutants(t, true)
	faults := map[string]analyze.Mutant{}
	for _, m := range set.Mutants {
		if m.Fault {
			faults[m.Operator+" "+m.Description] = m
		}
	}
	for _, want := range []struct{ key, fragment string }{
		{"fault-error an injected failure of client.Do", "goharnessFault2(client.Do(req))"},
		{"fault-error an injected failure of http.NewRequestWithContext", "goharnessFault2(http.NewRequestWithContext(ctx"},
		{"fault-status the response of client.Do turned into a 503", "; if resp != nil { resp.StatusCode = 503 }"},
		{"fault-duplicate s.Save performed twice", "s.Save(ctx, url); s.Save(ctx, url)"},
		{"fault-cancel an already cancelled context passed to s.Save", "s.Save(goharnessCancelled(ctx), url)"},
	} {
		m, ok := faults[want.key]
		if !ok {
			t.Errorf("no fault %q among %d fault mutant(s)", want.key, len(faults))
			continue
		}
		if !strings.Contains(string(m.Source), want.fragment) {
			t.Errorf("%s: source lacks %q", want.key, want.fragment)
		}
	}
	for _, m := range set.Mutants {
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, m.File, m.Source, parser.SkipObjectResolution); err != nil {
			t.Errorf("%s at line %d does not parse: %v", m.Operator, m.Line, err)
		}
		if m.Support == nil {
			continue
		}
		if _, err := parser.ParseFile(fset, analyze.SupportFileName, m.Support, parser.SkipObjectResolution); err != nil {
			t.Errorf("the support file of %s does not parse: %v", m.Operator, err)
		}
		if !strings.HasPrefix(string(m.Support), "package svc\n") {
			t.Errorf("the support file joins the wrong package:\n%s", m.Support)
		}
	}
}

const flagService = `package flags

// Depth reports how many items wait under name, or -1 when name is unknown.
func Depth(lists map[string][]int, name string) int {
	l, ok := lists[name]
	if !ok {
		return -1
	}
	return len(l)
}

// Allowed reports whether a feature may run.
func Allowed(enabled, admin bool) string {
	if enabled && admin {
		return "yes"
	}
	return "no"
}

// Small already offers a comparison to flip.
func Small(n int) string {
	if n < 10 {
		return "small"
	}
	return "large"
}
`

// TestABooleanConditionIsNegated holds the operator for the decision that has
// no comparison in it. Without it a function whose only branch tests a flag,
// the comma-ok form above all, offered nothing to damage, and a change made of
// such functions discharged test-effectiveness on no evidence at all. A
// condition another operator already changes is left to that operator.
func TestABooleanConditionIsNegated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSource(t, dir, "flags/flags.go", flagService)
	set, err := analyze.GenerateMutants(t.Context(), os.DirFS(dir), []analyze.FunctionTarget{
		{Package: "flags", File: "flags/flags.go", Name: "Depth"},
		{Package: "flags", File: "flags/flags.go", Name: "Allowed"},
		{Package: "flags", File: "flags/flags.go", Name: "Small"},
	}, analyze.MutantOptions{})
	if err != nil {
		t.Fatalf("GenerateMutants: %v", err)
	}
	var negated []string
	for _, m := range set.Mutants {
		if m.Operator != "negation" {
			continue
		}
		switch {
		case strings.Contains(string(m.Source), "\tif ok {\n\t\treturn -1"):
			negated = append(negated, "Depth")
		case strings.Contains(string(m.Source), "\tif !(enabled && admin) {"):
			negated = append(negated, "Allowed")
		default:
			t.Errorf("negation at line %d produced unexpected source:\n%s", m.Line, m.Source)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), "flags.go", m.Source, 0); err != nil {
			t.Errorf("negation at line %d does not parse: %v", m.Line, err)
		}
	}
	slices.Sort(negated)
	if !slices.Equal(negated, []string{"Allowed", "Depth"}) {
		t.Errorf("negated = %v, want Depth's comma-ok test and Allowed's flag test, and not Small's comparison", negated)
	}
	if set.Unmutated != 0 {
		t.Errorf("unmutated targets = %d, want every function to offer something", set.Unmutated)
	}
}
