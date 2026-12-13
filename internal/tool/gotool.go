package tool

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"go/version"
	"io"
	"maps"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// GoVersion reports the toolchain version string, for example "go1.26.4".
func GoVersion() string {
	return runtime.Version()
}

// VetDiagnostic is one go vet finding, already resolved to a position.
type VetDiagnostic struct {
	Package  string
	Analyzer string
	File     string
	Line     int
	Column   int
	Message  string
}

// RunVet runs the official vet analyzers over the given package patterns and
// returns parsed diagnostics. Diagnostics are findings, not failures; only an
// inability to run vet is an error.
func RunVet(ctx context.Context, runner Runner, dir string, patterns []string) ([]VetDiagnostic, error) {
	args := append([]string{"vet", "-json"}, patterns...)
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: args})
	if err != nil {
		return nil, err
	}
	stream := res.Stdout
	if strings.TrimSpace(stream) == "" {
		stream = res.Stderr
	}
	diags, parseErr := parseVetJSON(stream)
	if parseErr != nil {
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("go vet exited %d: %s", res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 20)))
		}
		return nil, parseErr
	}
	if res.ExitCode != 0 && len(diags) == 0 {
		return nil, fmt.Errorf("go vet exited %d without diagnostics: %s",
			res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 20)))
	}
	return diags, nil
}

func parseVetJSON(stream string) ([]VetDiagnostic, error) {
	entries, err := decodeAnalysisJSON(stream)
	if err != nil {
		return nil, err
	}
	var out []VetDiagnostic
	for _, entry := range entries {
		if entry.Failure != "" {
			return nil, fmt.Errorf("vet analyzer %s failed on %s: %s",
				entry.Analyzer, entry.Package, entry.Failure)
		}
		for _, d := range entry.Diagnostics {
			file, line, col := splitPosition(d.Posn)
			out = append(out, VetDiagnostic{
				Package:  entry.Package,
				Analyzer: entry.Analyzer,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  d.Message,
			})
		}
	}
	return out, nil
}

func splitPosition(posn string) (file string, line, col int) {
	parts := strings.Split(posn, ":")
	switch len(parts) {
	case 0:
		return "", 0, 0
	case 1:
		return parts[0], 0, 0
	case 2:
		return parts[0], parseInt(parts[1]), 0
	default:
		return strings.Join(parts[:len(parts)-2], ":"),
			parseInt(parts[len(parts)-2]), parseInt(parts[len(parts)-1])
	}
}

// parseInt returns zero for anything that is not a decimal number, which is how
// a caller reads a missing line or column.
func parseInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

// BuildFailure is a compile error reported by go build.
type BuildFailure struct {
	File    string
	Line    int
	Column  int
	Message string
}

// RunBuild compiles the given patterns. When the scope contains a main package,
// the linked executables go to a scratch directory so nothing is written inside
// the worktree; library-only scopes produce no output files at all, and go
// build refuses an output directory in that case.
func RunBuild(ctx context.Context, runner Runner, dir string, patterns []string, hasMain bool) (failures []BuildFailure, err error) {
	args := []string{"build"}
	if hasMain {
		outDir, mkErr := os.MkdirTemp("", "goharness-build-")
		if mkErr != nil {
			return nil, fmt.Errorf("creating build output directory: %w", mkErr)
		}
		defer func() { err = errors.Join(err, os.RemoveAll(outDir)) }()
		args = append(args, "-o", outDir)
	}
	args = append(args, patterns...)
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: args})
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 {
		return nil, nil
	}
	failures = parseCompilerOutput(res.Stderr)
	if len(failures) == 0 {
		return nil, fmt.Errorf("go build exited %d without parsable diagnostics: %s",
			res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 20)))
	}
	return failures, nil
}

func parseCompilerOutput(stderr string) []BuildFailure {
	var out []BuildFailure
	for line := range strings.SplitSeq(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "go: ") {
			continue
		}
		loc, msg, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		file, lineNo, col := splitPosition(loc)
		if lineNo == 0 {
			continue
		}
		out = append(out, BuildFailure{File: file, Line: lineNo, Column: col, Message: msg})
	}
	return out
}

// TestFailure is a failing test or test binary.
type TestFailure struct {
	Package string
	Test    string
	Output  string
}

type testEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
	// FailedBuild names the build whose failure this package-level fail event
	// reports, so a package that never compiled is told apart from one whose
	// tests ran and failed. The build itself is announced by a build-fail
	// event keyed by ImportPath, and only the two together tell the story.
	FailedBuild string `json:"FailedBuild"`
}

// TestRun is what one go test invocation reported.
type TestRun struct {
	Failures []TestFailure
	// Started holds every top-level test go test reported starting, by
	// package. A test a build declares and this does not hold was started by
	// nothing: the package's result says nothing about it.
	Started map[string]map[string]bool
	// Cut names the packages whose test binary did not reach its own end: it
	// did not build, or it died inside a test, so the tests after that one
	// never had the chance to start.
	Cut map[string]bool
}

// Ran reports whether a top-level test of a package started.
func (r *TestRun) Ran(pkg, test string) bool { return r.Started[pkg][test] }

// Merge folds another invocation's report into this one.
func (r *TestRun) Merge(other TestRun) {
	r.Failures = append(r.Failures, other.Failures...)
	for pkg, tests := range other.Started {
		if r.Started == nil {
			r.Started = map[string]map[string]bool{}
		}
		if r.Started[pkg] == nil {
			r.Started[pkg] = map[string]bool{}
		}
		maps.Copy(r.Started[pkg], tests)
	}
	for pkg := range other.Cut {
		if r.Cut == nil {
			r.Cut = map[string]bool{}
		}
		r.Cut[pkg] = true
	}
}

// RunTests runs go test over the given patterns and returns failures. Extra
// arguments such as -race are appended by the caller.
func RunTests(ctx context.Context, runner Runner, dir string, patterns, extraArgs []string) ([]TestFailure, error) {
	run, err := ObserveTests(ctx, runner, dir, patterns, extraArgs)
	return run.Failures, err
}

// ObserveTests runs go test over the given patterns and returns the failures
// together with the tests that started.
func ObserveTests(ctx context.Context, runner Runner, dir string, patterns, extraArgs []string) (TestRun, error) {
	// Vet is a separate producer with the full analyzer set; letting go test
	// re-run its subset would surface vet findings as test failures and would
	// refuse overlay-injected virtual packages it cannot chdir into.
	args := []string{"test", "-json", "-count=1", "-vet=off"}
	// go test stops each test binary after ten minutes unless told otherwise,
	// and a large package under the race detector can need longer. The binary
	// then panics as if a test had failed: a limit of the tool reported as a
	// fact about the code. A run with a deadline already stops everything it
	// started when that deadline passes, and says the budget was the cause, so
	// the deadline is the only limit it should have.
	if _, bounded := ctx.Deadline(); bounded {
		args = append(args, "-timeout=0")
	}
	args = append(args, extraArgs...)
	args = append(args, patterns...)

	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: args})
	if err != nil {
		return TestRun{}, err
	}
	run, parseErr := parseTestJSON(res.Stdout)
	if parseErr != nil {
		return TestRun{}, fmt.Errorf("%w (go test exit %d, stderr: %s)",
			parseErr, res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 10)))
	}
	if res.ExitCode != 0 && len(run.Failures) == 0 {
		return TestRun{}, fmt.Errorf("go test exited %d without reporting a failing test: %s",
			res.ExitCode, strings.TrimSpace(firstLines(res.Stderr+res.Stdout, 20)))
	}
	return run, nil
}

func parseTestJSON(stdout string) (TestRun, error) {
	dec := jsontext.NewDecoder(strings.NewReader(stdout))
	events := testEvents{
		run:    TestRun{Started: map[string]map[string]bool{}, Cut: map[string]bool{}},
		output: map[string][]string{},
		closed: map[string]bool{},
	}
	for {
		var ev testEvent
		if err := json.UnmarshalDecode(dec, &ev); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return TestRun{}, fmt.Errorf("decoding go test JSON: %w", err)
		}
		switch ev.Action {
		case "run":
			events.started(ev)
		case "output":
			events.wrote(ev)
		case "fail":
			events.failed(ev)
		}
	}
	events.run.Failures = keepLeafFailures(events.run.Failures)
	return events.run, nil
}

// testEvents folds the events of one go test run into what the run showed.
type testEvents struct {
	run    TestRun
	output map[string][]string
	// closed holds the packages whose binary wrote its own closing line, which
	// it does on the way out of m.Run and at no other time.
	closed map[string]bool
}

func (e *testEvents) key(ev testEvent) string { return ev.Package + "\x00" + ev.Test }

func (e *testEvents) started(ev testEvent) {
	// A subtest starts under its parent, which has started already.
	if ev.Test == "" || strings.Contains(ev.Test, "/") {
		return
	}
	if e.run.Started[ev.Package] == nil {
		e.run.Started[ev.Package] = map[string]bool{}
	}
	e.run.Started[ev.Package][ev.Test] = true
}

func (e *testEvents) wrote(ev testEvent) {
	e.output[e.key(ev)] = append(e.output[e.key(ev)], ev.Output)
	if ev.Test == "" && (ev.Output == "FAIL\n" || ev.Output == "PASS\n") {
		e.closed[ev.Package] = true
	}
}

func (e *testEvents) failed(ev testEvent) {
	if ev.Test == "" && (ev.FailedBuild != "" || !e.closed[ev.Package]) {
		e.run.Cut[ev.Package] = true
	}
	e.run.Failures = append(e.run.Failures, TestFailure{
		Package: ev.Package,
		Test:    ev.Test,
		Output:  strings.Join(e.output[e.key(ev)], ""),
	})
}

// keepLeafFailures drops the package-level failure event when at least one
// named test in that package already failed, so one defect is one finding.
func keepLeafFailures(failures []TestFailure) []TestFailure {
	named := map[string]bool{}
	for _, f := range failures {
		if f.Test != "" {
			named[f.Package] = true
		}
	}
	out := failures[:0]
	for _, f := range failures {
		if f.Test == "" && named[f.Package] {
			continue
		}
		out = append(out, f)
	}
	return out
}

// TestState is what go test reported for one test it was asked for by name.
type TestState string

// Outcomes of a named test.
const (
	TestPassed  TestState = "passed"
	TestFailed  TestState = "failed"
	TestSkipped TestState = "skipped"
	// TestAbsent is a name no test in the build answered to: a misspelling, a
	// deleted test, or a file a build constraint leaves out.
	TestAbsent TestState = "absent"
	// TestUnbuilt is a package whose tests did not compile, so nothing ran.
	TestUnbuilt TestState = "unbuilt"
)

// NamedTest is the outcome of one named test, with what it printed when the
// outcome is a failure.
type NamedTest struct {
	State  TestState
	Output string
}

// RunNamedTests runs the named top-level tests of one package pattern and
// reports what happened to each of them.
//
// Every name gets an outcome. go test exits zero when a -run pattern matches
// nothing, so a caller that reads the exit status alone takes a test that does
// not exist for one that passed; only a pass event carrying the name says the
// test ran and passed.
func RunNamedTests(ctx context.Context, runner Runner, dir, pattern string, names []string) (map[string]NamedTest, error) {
	args := []string{"test", "-json", "-count=1", "-vet=off"}
	if _, bounded := ctx.Deadline(); bounded {
		args = append(args, "-timeout=0")
	}
	args = append(args, "-run", "^("+strings.Join(names, "|")+")$", pattern)
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: args})
	if err != nil {
		return nil, err
	}
	out, err := parseNamedTests(res.Stdout, names)
	if err != nil {
		return nil, fmt.Errorf("%w (go test exit %d, stderr: %s)",
			err, res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 10)))
	}
	return out, nil
}

func parseNamedTests(stdout string, names []string) (map[string]NamedTest, error) {
	out := make(map[string]NamedTest, len(names))
	for _, name := range names {
		out[name] = NamedTest{State: TestAbsent}
	}
	dec := jsontext.NewDecoder(strings.NewReader(stdout))
	output := map[string][]string{}
	unbuilt := false
	for {
		var ev testEvent
		if err := json.UnmarshalDecode(dec, &ev); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding go test JSON: %w", err)
		}
		if ev.Action == "build-fail" || (ev.Action == "fail" && ev.FailedBuild != "") {
			unbuilt = true
		}
		if _, asked := out[ev.Test]; !asked {
			continue
		}
		switch ev.Action {
		case "output":
			output[ev.Test] = append(output[ev.Test], ev.Output)
		case "pass":
			out[ev.Test] = NamedTest{State: TestPassed}
		case "skip":
			out[ev.Test] = NamedTest{State: TestSkipped}
		case "fail":
			out[ev.Test] = NamedTest{State: TestFailed, Output: strings.Join(output[ev.Test], "")}
		}
	}
	if unbuilt {
		for name, result := range out {
			if result.State == TestAbsent {
				out[name] = NamedTest{State: TestUnbuilt}
			}
		}
	}
	return out, nil
}

// RunModTidy checks module tidiness without writing anything.
func RunModTidy(ctx context.Context, runner Runner, dir string) (string, error) {
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: []string{"mod", "tidy", "-diff"}})
	if err != nil {
		return "", err
	}
	if res.ExitCode == 0 {
		return "", nil
	}
	diff := strings.TrimSpace(res.Stdout)
	if diff == "" {
		return "", fmt.Errorf("go mod tidy -diff exited %d: %s",
			res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 20)))
	}
	return diff, nil
}

// ResolveGoVersion reports the toolchain version the go command in dir will
// actually use, as a "go1.26.6" string.
//
// GoVersion names the toolchain this binary was built with, which is a
// different question and the wrong one for anything that judges the module: a
// harness built with one release can be asked to verify a module another
// release compiles. The answer is read through the same sanitised environment
// every other check runs under, so a stray GOFLAGS or GOTOOLCHAIN in the
// operator's shell cannot move it.
func ResolveGoVersion(ctx context.Context, runner Runner, dir string) (string, error) {
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: []string{"env", "GOVERSION"}})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("go env GOVERSION exited %d: %s",
			res.ExitCode, strings.TrimSpace(firstLines(res.Stderr, 5)))
	}
	version := strings.TrimSpace(res.Stdout)
	if version == "" {
		return "", errors.New("go env GOVERSION reported nothing")
	}
	return version, nil
}

// CompareGoVersions orders two "go1.26.6" strings by release, returning a
// negative number when a precedes b. It is go/version's ordering: release
// numbers compare as integers (go1.26.10 is newer than go1.26.9, which sorts
// the other way as text), a release candidate precedes its release (go1.27rc1
// is below a floor of go1.27.0, as a floor means it to be), and the bare
// language version go1.27 precedes them both.
//
// A string that is not a version, such as a devel or gccgo build, compares
// equal to everything: the caller treats that as "no opinion" rather than as
// an ordering, and never calls a toolchain it cannot read below the floor.
func CompareGoVersions(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if !version.IsValid(a) || !version.IsValid(b) {
		return 0
	}
	return version.Compare(a, b)
}
