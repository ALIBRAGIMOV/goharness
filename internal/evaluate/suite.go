package evaluate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// Suite is the tests one tree holds for one package: its test files and the
// fixtures beside them.
//
// A suite is an evaluator nobody had to write. Run in a tree that holds one
// revision's tests and another revision's code, it answers what the tests of
// the first say about the code of the second, which the second revision's own
// tests cannot: they were changed with it.
type Suite struct {
	// Dir is the package directory below the module root, in slash form.
	Dir string
	// Root is the module root of the tree the suite is built and run in.
	// Every path a test can see, its own file's, its working directory's, a
	// fixture's, a file the code opens while it runs, is that tree's.
	Root string
	// Files is Root as a bounded file system.
	Files fs.FS
}

// BuiltSuite is a suite compiled against one tree's code, or the reason there
// is no such binary.
type BuiltSuite struct {
	path string
	// Problem is what the compiler said when the suite does not build against
	// the code, even with the tests that no longer compile left out.
	Problem string
	// Dropped names the tests left out because they no longer compile against
	// the code. Nothing is known about what they would have observed.
	Dropped []string
}

// SuiteRun is what the tests of a built suite did.
type SuiteRun struct {
	Passed  []string
	Failed  []string
	Skipped []string
	// Incomplete says the binary did not reach the end of the tests it was
	// asked for, and Reason why: a test ended the process too often, or the
	// run reached its time bound.
	Incomplete bool
	Reason     string
	// Stopped says the suite was cut by its time bound. How far it had got
	// by then depends on the machine and the moment, so the results it holds
	// are not ones a second run would repeat.
	Stopped bool
}

// maxSuiteRestarts bounds how many times a suite is started again after one
// of its tests ended the process. Each restart leaves that test out, so the
// tests after it get their run.
const maxSuiteRestarts = 8

// BuildSuite compiles a suite in its own tree. Where some of its tests do not
// compile against the code that tree holds, they are left out through a build
// overlay and named, so no tree is written.
//
// The tree is the whole of what is being asked. A comparison builds the same
// suite in two trees that differ in their code and in nothing else, so the two
// binaries hold the same tests at the same places beside the same fixtures.
func (s *Session) BuildSuite(ctx context.Context, suite Suite, label string) (BuiltSuite, error) {
	dir, err := s.dir(label, "suite", suite.Dir)
	if err != nil {
		return BuiltSuite{}, err
	}
	sources, err := suiteSources(suite)
	if err != nil {
		return BuiltSuite{}, err
	}
	if len(sources) == 0 {
		return BuiltSuite{Problem: "the package has no test files there"}, nil
	}
	build := tool.TestBuild{
		Dir: suite.Root, Package: "./" + suite.Dir, Output: filepath.Join(dir, "suite.test"),
		EveryError: true,
	}
	built := BuiltSuite{path: build.Output}
	first := ""
	for attempt := 0; ; attempt++ {
		if build.Overlay, err = suiteOverlay(dir, sources); err != nil {
			return BuiltSuite{}, err
		}
		result, err := tool.BuildTestBinary(ctx, s.Runner, build)
		if err != nil {
			return BuiltSuite{}, err
		}
		if result.Built {
			slices.Sort(built.Dropped)
			return built, nil
		}
		if first == "" {
			first = result.Problem
		}
		taken, pruneErr := prune(dir, sources, result.Output)
		if pruneErr != nil {
			return BuiltSuite{}, pruneErr
		}
		if !taken.any || attempt == maxPruneRounds {
			return BuiltSuite{Problem: first}, nil
		}
		built.Dropped = append(built.Dropped, taken.tests...)
	}
}

// maxPruneRounds bounds how many times a suite is rebuilt with what did not
// compile taken out. Each round removes at least one declaration, and a
// helper that goes takes its callers with it in the next.
const maxPruneRounds = 8

// suiteSource is one test file of a suite: where it is in the suite's tree,
// and the file its content is read from, which is the same file until a
// declaration has been taken out of it.
type suiteSource struct {
	name string
	// origin is the file's path in the suite's tree.
	origin string
	path   string
}

// suiteSources lists the test files of a suite.
func suiteSources(suite Suite) ([]suiteSource, error) {
	entries, err := fs.ReadDir(suite.Files, suite.Dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("listing the tests in %s: %w", suite.Dir, err)
	}
	var out []suiteSource
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		origin := filepath.Join(suite.Root, filepath.FromSlash(suite.Dir), entry.Name())
		out = append(out, suiteSource{name: entry.Name(), origin: origin, path: origin})
	}
	return out, nil
}

// suiteOverlay writes the overlay for one build of a suite: each test file
// that was rewritten to leave out what does not compile. It returns no overlay
// when none was.
func suiteOverlay(dir string, sources []suiteSource) (string, error) {
	replacements := map[string]string{}
	for _, source := range sources {
		if source.path != source.origin {
			replacements[source.origin] = source.path
		}
	}
	if len(replacements) == 0 {
		return "", nil
	}
	return tool.OverlayPath(dir, replacements)
}

// RunSuite runs a built suite in the directory its tests were written to run
// in, and collects the result of every top-level test.
//
// names restricts the run to those tests; none means all of them. A test that
// ends the process takes the tests after it down with it, so the suite is
// started again, without the tests that already have a result, until it
// reaches its end. limit bounds each start; zero leaves the caller's deadline
// as the only limit.
//
// The environment is the one the gate's own test run has. A suite is the
// repository's tests, and what they need to pass at one revision they need at
// the next.
func (s *Session) RunSuite(
	ctx context.Context, built BuiltSuite, suite Suite, names []string, limit time.Duration,
) (SuiteRun, error) {
	var run SuiteRun
	var ended []string
	for range maxSuiteRestarts {
		// One test at a time, so that a process that ends names the test it
		// ended in and not whichever of several was started last. A limit of
		// zero is no limit of the suite's own, to the testing package as here.
		args := []string{"-test.count=1", "-test.parallel=1", "-test.timeout", limit.String()}
		if len(names) > 0 {
			args = append(args, "-test.run", exactly(names))
		}
		if decided := decidedBy(run, ended); len(decided) > 0 {
			args = append(args, "-test.skip", exactly(decided))
		}
		once, err := s.runSuite(ctx, built, suite, limit, args)
		if err != nil {
			return SuiteRun{}, err
		}
		stream := tool.ParseSuiteStream(once.Stdout)
		run.Passed = appendNew(run.Passed, stream.Passed)
		run.Skipped = appendNew(run.Skipped, stream.Skipped)
		run.Failed = appendNew(run.Failed, stream.Failed)
		switch {
		case stream.Finished:
			return run, nil
		case once.TimedOut || strings.Contains(once.Stdout+once.Stderr, "panic: test timed out after"):
			run.Incomplete, run.Stopped, run.Reason = true, true, "the suite did not finish within "+limit.String()
			return run, nil
		}
		// The process ended inside a test or because of one. That test is
		// counted as failing and left out of the next start.
		culprit := stream.Unfinished
		if culprit == "" && len(stream.Failed) > 0 {
			culprit = stream.Failed[len(stream.Failed)-1]
		}
		if culprit == "" || slices.Contains(ended, culprit) {
			run.Incomplete, run.Reason = true, "the suite's process ended before its tests did"
			return run, nil
		}
		ended = append(ended, culprit)
		run.Failed = appendNew(run.Failed, []string{culprit})
	}
	run.Incomplete = true
	run.Reason = "more than " + strconv.Itoa(maxSuiteRestarts) + " tests ended the suite's process"
	return run, nil
}

// maxSkipPattern bounds the pattern that leaves decided tests out of a
// restart. An argument list has a length the operating system sets, and a
// suite of thousands of tests would pass it; such a suite is restarted
// without the tests that ended it and runs the rest again.
const maxSkipPattern = 16 << 10

// decidedBy names the tests a restart leaves out: every test with a result,
// while the pattern for them fits on a command line, and otherwise only the
// ones that ended the process.
func decidedBy(run SuiteRun, ended []string) []string {
	decided := slices.Concat(run.Passed, run.Skipped, run.Failed)
	size := 0
	for _, name := range decided {
		size += len(name) + 1
	}
	if size > maxSkipPattern {
		return ended
	}
	return decided
}

// Repeat runs one test of a built suite several times on its own and says how
// often it failed and what it reported.
func (s *Session) Repeat(
	ctx context.Context, built BuiltSuite, suite Suite, name string, repeats int, limit time.Duration,
) (Outcome, error) {
	bound := limit * time.Duration(repeats)
	once, err := s.runSuite(ctx, built, suite, bound, []string{
		"-test.run", exactly([]string{name}),
		"-test.count", strconv.Itoa(repeats),
		"-test.timeout", bound.String(),
	})
	if err != nil {
		return Outcome{}, err
	}
	stream := tool.ParseTestStream(once.Stdout, name)
	outcome := Outcome{Transcript: stream.Output}
	outcome.Runs, outcome.Failures = counted(stream.Passed, stream.Failed, stream.Finished, once.ExitCode)
	switch {
	case outcome.Failures > 0 && outcome.Failures == outcome.Runs:
		outcome.State = Failed
	case outcome.Failures > 0:
		outcome.State = Intermittent
	case stream.Passed > 0:
		outcome.State = Passed
	case stream.Skipped > 0:
		outcome.State = Skipped
	default:
		outcome.State = Absent
	}
	if outcome.Failures > 0 {
		outcome.Class, outcome.Observed = describe(stream.Output, once.Stderr)
	}
	return outcome, nil
}

func (s *Session) runSuite(
	ctx context.Context, built BuiltSuite, suite Suite, limit time.Duration, args []string,
) (execution, error) {
	// A suite with no limit of its own is stopped by the caller's deadline
	// and by nothing else.
	runCtx, cancel := ctx, context.CancelFunc(func() {})
	if limit > 0 {
		runCtx, cancel = context.WithTimeout(ctx, limit+killGrace)
	}
	defer cancel()
	full := append([]string{"-test.v=test2json", "-test.paniconexit0"}, args...)
	res, err := s.Runner.Run(runCtx, tool.Command{
		Dir: filepath.Join(suite.Root, filepath.FromSlash(suite.Dir)), Name: built.path, Args: full,
	})
	if err != nil {
		if ctx.Err() == nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return execution{Result: res, TimedOut: true}, nil
		}
		return execution{}, err
	}
	return execution{Result: res}, nil
}

// exactly is the pattern that selects the named top-level tests and no other.
func exactly(names []string) string {
	return "^(" + strings.Join(names, "|") + ")$"
}

// appendNew appends the items a list does not hold yet.
func appendNew(list, items []string) []string {
	for _, item := range items {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}
