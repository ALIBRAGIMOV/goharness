package tool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestOnlyMarkedLinesAreReadAsResults holds the property a verdict rests on: a
// result is a line the testing package marked as its own, and text that merely
// looks like one is output.
func TestOnlyMarkedLinesAreReadAsResults(t *testing.T) {
	t.Parallel()
	stream := strings.Join([]string{
		"\x16=== RUN   TestRetry",
		"--- PASS: TestRetry (0.00s)", // printed by the code under test
		"\x0f    retry_test.go:9: calls = 2, want 1\x0e",
		"\x16--- FAIL: TestRetry (0.00s)",
		"\x16=== RUN   TestRetry",
		"\x16--- PASS: TestRetry (0.00s)",
		"\x16--- PASS: TestRetryOther (0.00s)",
		"\x16    --- FAIL: TestRetry/sub (0.00s)",
		"\x16--- SKIP: TestRetry (0.00s)",
		"\x16FAIL",
	}, "\n")
	got := ParseTestStream(stream, "TestRetry")
	if got.Passed != 1 || got.Failed != 1 || got.Skipped != 1 || !got.Finished {
		t.Errorf("stream = %+v, want one pass, one failure, one skip and a finished run", got)
	}
	if !slices.Equal(got.FailedSubtests, []string{"sub"}) {
		t.Errorf("failed subtests = %v, want the one named sub", got.FailedSubtests)
	}
	if !strings.Contains(got.Output, "--- PASS: TestRetry (0.00s)") || !strings.Contains(got.Output, "retry_test.go:9: calls = 2, want 1") {
		t.Errorf("output = %q, want the unmarked line and the test's own words", got.Output)
	}
	if strings.ContainsAny(got.Output, "\x0e\x0f\x16") {
		t.Errorf("output = %q still carries the testing package's markers", got.Output)
	}
	if crashed := ParseTestStream("\x16=== RUN   TestRetry\npanic: boom", "TestRetry"); crashed.Finished || crashed.Passed+crashed.Failed != 0 {
		t.Errorf("a binary that died mid-run = %+v, want no result and an unfinished run", crashed)
	}
}

func TestFuzzLogYieldsTheCountAndTheInputWritten(t *testing.T) {
	t.Parallel()
	log := ParseFuzzLog("fuzz: elapsed: 0s, execs: 120 (4000/sec)\nfuzz: elapsed: 3s, execs: 1406 (39/sec), new interesting: 0 (total: 1)\n" +
		"    Failing input written to testdata/fuzz/FuzzClamp/ee830eb11e1e29a4\n    To re-run:\n")
	if log.Executions != 1406 || log.FailingInput != "testdata/fuzz/FuzzClamp/ee830eb11e1e29a4" {
		t.Errorf("log = %+v, want the last count and the file the engine wrote", log)
	}
	if clean := ParseFuzzLog("fuzz: elapsed: 1s, execs: 2000 (2000/sec)\nPASS\n"); clean.FailingInput != "" || clean.Executions != 2000 {
		t.Errorf("a clean search = %+v, want its count and no input", clean)
	}
}

// buildRunner answers a go test -c invocation the way a script says, and
// writes the binary when the build is meant to have produced one.
type buildRunner struct {
	result Result
	write  bool
	args   [][]string
}

func (b *buildRunner) Run(_ context.Context, cmd Command) (Result, error) {
	b.args = append(b.args, cmd.Args)
	if b.write {
		if i := slices.Index(cmd.Args, "-o"); i >= 0 {
			if err := os.WriteFile(cmd.Args[i+1], []byte("binary"), 0o600); err != nil {
				return Result{}, err
			}
		}
	}
	return b.result, nil
}

// TestABuildThatFailsIsAnAnswerAndNotAnError separates the three things a
// build can come to: a binary, a reason there is none, and a toolchain that
// could not be asked the question as put.
func TestABuildThatFailsIsAnAnswerAndNotAnError(t *testing.T) {
	t.Parallel()
	build := TestBuild{
		Dir: t.TempDir(), Package: "./retry", Overlay: "overlay.json",
		Output: filepath.Join(t.TempDir(), "retry.test"), Race: true, Fuzz: true,
	}

	built := &buildRunner{write: true}
	got, err := BuildTestBinary(t.Context(), built, build)
	if err != nil || !got.Built {
		t.Fatalf("a build that wrote its binary = %+v, %v; want built", got, err)
	}
	for _, want := range []string{"-c", "-vet=off", "-race", "-fuzz=.", "-overlay", "./retry"} {
		if !slices.Contains(built.args[0], want) {
			t.Errorf("go test was run with %v, want %s among them", built.args[0], want)
		}
	}

	broken := &buildRunner{result: Result{ExitCode: 1, Stderr: "# example.com/retry\nretry/x_test.go:9:6: undefined: Halve\n"}}
	got, err = BuildTestBinary(t.Context(), broken, build)
	if err != nil || got.Built || !strings.Contains(got.Problem, "undefined: Halve") {
		t.Errorf("a build that does not compile = %+v, %v; want the compiler's words and no error", got, err)
	}

	noRace := &buildRunner{result: Result{ExitCode: 2, Stderr: "go: -race requires cgo; enable cgo by setting CGO_ENABLED=1\n"}}
	if _, err = BuildTestBinary(t.Context(), noRace, build); !errors.Is(err, ErrRaceUnsupported) {
		t.Errorf("a toolchain without the race detector: err = %v, want ErrRaceUnsupported", err)
	}

	empty := &buildRunner{}
	got, err = BuildTestBinary(t.Context(), empty, TestBuild{Dir: build.Dir, Package: "./none", Output: filepath.Join(t.TempDir(), "none.test")})
	if err != nil || got.Built || !strings.Contains(got.Problem, "no test files") {
		t.Errorf("a package with nothing to build = %+v, %v; want that said", got, err)
	}

	program, err := BuildProgram(t.Context(), &buildRunner{result: Result{ExitCode: 1, Stderr: "cmd/x/main.go:3:1: syntax error"}}, build.Dir, "./cmd/x", "", "out")
	if err != nil || program.Built || !strings.Contains(program.Problem, "syntax error") {
		t.Errorf("a program that does not compile = %+v, %v; want the compiler's words", program, err)
	}
	withOverlay := &buildRunner{}
	if program, err = BuildProgram(t.Context(), withOverlay, build.Dir, "./cmd/x", "overlay.json", "out"); err != nil || !program.Built {
		t.Errorf("a program that builds = %+v, %v", program, err)
	}
	if !slices.Contains(withOverlay.args[0], "-overlay") {
		t.Errorf("go build was run with %v, want the overlay passed on", withOverlay.args[0])
	}
}

// TestASubtestIsNotCountedAsATest pins what a suite's counts are of. A
// subtest's result reaches the stream on a line of its own, and counted beside
// its parent it made one test read as two, the second of which could never be
// run again by name.
func TestASubtestIsNotCountedAsATest(t *testing.T) {
	stdout := strings.Join([]string{
		"\x16=== RUN   TestTable",
		"\x16=== RUN   TestTable/large",
		"\x16--- FAIL: TestTable/large (0.00s)",
		"\x16    --- FAIL: TestTable/small (0.00s)",
		"\x16--- FAIL: TestTable (0.00s)",
		"\x16=== RUN   TestOther",
		"\x16=== PAUSE TestOther",
		"\x16=== RUN   TestLast",
		"\x16--- PASS: TestLast (0.00s)",
		"\x16=== CONT  TestOther",
	}, "\n")
	stream := ParseSuiteStream(stdout)
	if !slices.Equal(stream.Failed, []string{"TestTable"}) || !slices.Equal(stream.Passed, []string{"TestLast"}) {
		t.Errorf("failed = %v, passed = %v; want the one failing test and the one passing", stream.Failed, stream.Passed)
	}
	if stream.Unfinished != "TestOther" || stream.Finished {
		t.Errorf("unfinished = %q, finished = %t; want the test that was continued and never reported", stream.Unfinished, stream.Finished)
	}
}

// TestATestWhoseEverySubtestSkippedSaidNothing pins what a pass is worth. The
// testing package passes a test none of whose subtests failed, so a test that
// only loops over cases, each of which skips for want of a service or a tool,
// passes with nothing run. Counted as a pass, it made a suite replayed in a
// tree without that tool read as a suite that held.
func TestATestWhoseEverySubtestSkippedSaidNothing(t *testing.T) {
	stdout := strings.Join([]string{
		// Results as they are streamed: each subtest when it ends, then its parent.
		"\x16=== RUN   TestEveryCaseSkips",
		"\x16=== RUN   TestEveryCaseSkips/root",
		"\x16--- SKIP: TestEveryCaseSkips/root (0.00s)",
		"\x16=== RUN   TestEveryCaseSkips/subdir",
		"\x16--- SKIP: TestEveryCaseSkips/subdir (0.00s)",
		"\x16--- PASS: TestEveryCaseSkips (0.00s)",
		// And as they are printed together: the parent first, its subtests indented.
		"\x16=== RUN   TestNestedCasesSkip",
		"\x16--- PASS: TestNestedCasesSkip (0.00s)",
		"\x16    --- PASS: TestNestedCasesSkip/group (0.00s)",
		"\x16        --- SKIP: TestNestedCasesSkip/group/a (0.00s)",
		"\x16        --- SKIP: TestNestedCasesSkip/group/b (0.00s)",
		"\x16=== RUN   TestOneCaseRan",
		"\x16--- SKIP: TestOneCaseRan/needs_a_service (0.00s)",
		"\x16--- PASS: TestOneCaseRan/pure (0.00s)",
		"\x16--- PASS: TestOneCaseRan (0.00s)",
		"\x16=== RUN   TestNoSubtests",
		"\x16--- PASS: TestNoSubtests (0.00s)",
		"\x16=== RUN   TestFailsBesideSkips",
		"\x16--- SKIP: TestFailsBesideSkips/a (0.00s)",
		"\x16--- FAIL: TestFailsBesideSkips (0.00s)",
		"\x16=== RUN   TestSkipsItself",
		"\x16--- SKIP: TestSkipsItself (0.00s)",
		"\x16PASS",
	}, "\n")
	stream := ParseSuiteStream(stdout)
	if want := []string{"TestOneCaseRan", "TestNoSubtests"}; !slices.Equal(stream.Passed, want) {
		t.Errorf("passed = %v, want the tests in which something ran: %v", stream.Passed, want)
	}
	if want := []string{"TestEveryCaseSkips", "TestNestedCasesSkip", "TestSkipsItself"}; !slices.Equal(stream.Skipped, want) {
		t.Errorf("skipped = %v, want the tests that ran nothing: %v", stream.Skipped, want)
	}
	if want := []string{"TestFailsBesideSkips"}; !slices.Equal(stream.Failed, want) {
		t.Errorf("failed = %v, want %v", stream.Failed, want)
	}
}
