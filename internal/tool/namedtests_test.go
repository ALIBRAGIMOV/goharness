package tool

import (
	"errors"
	"strings"
	"testing"
)

func TestNamedTestsGetAnOutcomeEach(t *testing.T) {
	t.Parallel()
	const stream = `
{"Action":"run","Package":"example.com/app/billing","Test":"TestPasses"}
{"Action":"pass","Package":"example.com/app/billing","Test":"TestPasses"}
{"Action":"run","Package":"example.com/app/billing","Test":"TestFails"}
{"Action":"output","Package":"example.com/app/billing","Test":"TestFails","Output":"    refund_test.go:9: Refund twice = 2, want 1\n"}
{"Action":"fail","Package":"example.com/app/billing","Test":"TestFails"}
{"Action":"run","Package":"example.com/app/billing","Test":"TestSkips"}
{"Action":"skip","Package":"example.com/app/billing","Test":"TestSkips"}
{"Action":"run","Package":"example.com/app/billing","Test":"TestPasses/sub"}
{"Action":"fail","Package":"example.com/app/billing","Test":"TestUnasked"}
{"Action":"fail","Package":"example.com/app/billing"}
`
	names := []string{"TestPasses", "TestFails", "TestSkips", "TestMissing"}
	got, err := parseNamedTests(stream, names)
	if err != nil {
		t.Fatalf("parseNamedTests: %v", err)
	}
	want := map[string]TestState{
		"TestPasses": TestPassed, "TestFails": TestFailed, "TestSkips": TestSkipped, "TestMissing": TestAbsent,
	}
	for name, state := range want {
		if got[name].State != state {
			t.Errorf("parseNamedTests %s = %s, want %s", name, got[name].State, state)
		}
	}
	if len(got) != len(names) {
		t.Errorf("parseNamedTests reported %d tests, want only the %d asked for: %+v", len(got), len(names), got)
	}
	if out := got["TestFails"].Output; out != "    refund_test.go:9: Refund twice = 2, want 1\n" {
		t.Errorf("parseNamedTests kept %q for the failing test, want what it printed", out)
	}
}

// TestANamedTestThatNeverBuiltIsNotAbsent keeps the two remedies apart: a name
// nothing answers to is a contract to correct, and a package whose tests do
// not compile is code to fix.
func TestANamedTestThatNeverBuiltIsNotAbsent(t *testing.T) {
	t.Parallel()
	const stream = `
{"ImportPath":"example.com/app/billing [example.com/app/billing.test]","Action":"build-output","Output":"./refund_test.go:9:2: undefined: Refund\n"}
{"ImportPath":"example.com/app/billing [example.com/app/billing.test]","Action":"build-fail"}
{"Action":"fail","Package":"example.com/app/billing","FailedBuild":"example.com/app/billing [example.com/app/billing.test]"}
`
	got, err := parseNamedTests(stream, []string{"TestRefund"})
	if err != nil {
		t.Fatalf("parseNamedTests: %v", err)
	}
	if got["TestRefund"].State != TestUnbuilt {
		t.Errorf("parseNamedTests TestRefund = %s, want %s", got["TestRefund"].State, TestUnbuilt)
	}
}

func TestRunNamedTestsAsksForExactlyTheNamedTests(t *testing.T) {
	t.Parallel()
	runner := &stubRunner{result: Result{Stdout: `{"Action":"pass","Package":"example.com/app/billing","Test":"TestRefund"}`}}
	got, err := RunNamedTests(t.Context(), runner, "/module", "./billing", []string{"TestRefund", "TestVoid"})
	if err != nil {
		t.Fatalf("RunNamedTests: %v", err)
	}
	if got["TestRefund"].State != TestPassed || got["TestVoid"].State != TestAbsent {
		t.Errorf("RunNamedTests = %+v, want TestRefund passed and TestVoid absent", got)
	}
	args := strings.Join(runner.last.Args, " ")
	if runner.last.Dir != "/module" || !strings.Contains(args, "-run ^(TestRefund|TestVoid)$ ./billing") {
		t.Errorf("RunNamedTests ran go %s in %q, want the two tests of ./billing by anchored name in /module",
			args, runner.last.Dir)
	}
}

// TestRunNamedTestsNeverTurnsAFailedRunIntoAbsentTests keeps the two apart: a
// go command that could not start, or printed something that is not its event
// stream, is a failure of the run and says nothing about any test.
func TestRunNamedTestsNeverTurnsAFailedRunIntoAbsentTests(t *testing.T) {
	t.Parallel()
	failed := errors.New("fork/exec go: no such file or directory")
	if _, err := RunNamedTests(t.Context(), &stubRunner{err: failed}, ".", "./...", []string{"TestRefund"}); !errors.Is(err, failed) {
		t.Errorf("RunNamedTests with a runner that could not start = %v, want that error", err)
	}
	garbled := &stubRunner{result: Result{ExitCode: 1, Stdout: "FAIL not json", Stderr: "go: updates to go.mod needed"}}
	_, err := RunNamedTests(t.Context(), garbled, ".", "./...", []string{"TestRefund"})
	if err == nil || !strings.Contains(err.Error(), "updates to go.mod needed") {
		t.Errorf("RunNamedTests over output that is not an event stream = %v, want an error quoting what go printed", err)
	}
}
