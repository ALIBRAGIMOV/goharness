package verify

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// scriptedTests answers each run of go test from a script keyed by the first
// package pattern, and remembers what it was asked.
type scriptedTests struct {
	results map[string]tool.Result
	errs    map[string]error
	asked   []string
}

func (s *scriptedTests) Run(_ context.Context, cmd tool.Command) (tool.Result, error) {
	pattern := cmd.Args[len(cmd.Args)-1]
	s.asked = append(s.asked, pattern)
	return s.results[pattern], s.errs[pattern]
}

// TestAMutantIsGivenAMultipleOfWhatItsTestsTake holds the bound a deep run
// waits for one mutant. A scope whose unmutated tests were measured gets a
// multiple of the measurement, well below the whole per-mutant bound for a
// quick suite; a scope that could not be run keeps the whole bound, so a
// failed measurement never shortens anything; and a scope whose tests fail
// with no mutant applied is marked, because a mutant that fails them has shown
// nothing.
func TestAMutantIsGivenAMultipleOfWhatItsTestsTake(t *testing.T) {
	t.Parallel()
	const passing = `{"Action":"pass","Package":"example.com/p"}` + "\n"
	const failing = `{"Action":"fail","Package":"example.com/p","Test":"TestX"}` + "\n" + `{"Action":"fail","Package":"example.com/p"}` + "\n"
	runner := &scriptedTests{
		results: map[string]tool.Result{
			"./quick": {Stdout: passing}, "./red": {Stdout: failing, ExitCode: 1}, "./broken": {},
		},
		errs: map[string]error{"./broken": errors.New("the toolchain is not there")},
	}
	r := mutantRunner{
		c:         &comparison{engine: &Engine{Runner: runner}, head: &target{root: t.TempDir()}},
		perMutant: MutantTimeoutDeep,
	}
	bounds := r.calibrate(t.Context(), [][]string{{"./quick"}, {"./red"}, nil, {"./quick"}, {"./broken"}})

	if got := bounds[scopeKey([]string{"./quick"})]; got.failing || got.limit < mutantTimeSlack || got.limit > mutantTimeSlack+time.Minute {
		t.Errorf("a quick suite's mutants get %+v, want a little over %s and far under %s", got, mutantTimeSlack, MutantTimeoutDeep)
	}
	if got := bounds[scopeKey([]string{"./broken"})]; got.failing || got.limit != MutantTimeoutDeep {
		t.Errorf("a scope that could not be run gets %+v, want the whole bound %s", got, MutantTimeoutDeep)
	}
	if got := bounds[scopeKey([]string{"./red"})]; !got.failing {
		t.Errorf("a scope whose tests fail unmutated gets %+v, want it marked so that no mutant is offered to it", got)
	}
	if want := []string{"./quick", "./red", "./broken"}; !slices.Equal(runner.asked, want) {
		t.Errorf("scopes measured = %v, want each distinct scope once: %v", runner.asked, want)
	}
	if len(bounds) != 3 {
		t.Errorf("bounds = %v, want none for a mutant with no scope", bounds)
	}
}
