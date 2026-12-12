package evaluate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// killGrace is how much longer than its own timeout a test binary is given
// before the run stops waiting for it. The binary's timeout produces a
// goroutine dump, which is the evidence a hang leaves; the outer bound only
// exists for a process that ignores it.
const killGrace = 15 * time.Second

// maxObserved keeps a failure readable. The evaluator's first lines say what
// it expected; the rest is in the transcript for whoever replays it.
const maxObserved = 12

// scenario runs one evaluator the given number of times: its body for a test,
// its seed corpus and every recorded input for a fuzz function.
func (s *Session) scenario(
	ctx context.Context, bundle requirement.Bundle, subject Subject, effort Effort, u unit,
) (Outcome, error) {
	outcome := Outcome{Requirement: u.req, Race: u.binary.race}
	if u.binary.problem != "" {
		outcome.State = Unbuilt
		outcome.Detail = u.binary.problem
		return outcome, nil
	}
	recorded := append(boundaryInputs(bundle, u.req), effort.Recorded[u.req.ID]...)
	repeats := max(1, effort.Repeats)
	switch {
	case u.req.Exhaustive():
		domain, problem := exhaustiveInputs(bundle, u.req)
		if problem != "" {
			outcome.State, outcome.Detail = Absent, problem
			return outcome, nil
		}
		// Twice, because the claim that follows from passing rests on the code
		// giving one answer per input, and a second pass is the cheapest witness
		// against that being false.
		recorded, repeats, outcome.Exhausted = append(domain, effort.Recorded[u.req.ID]...), 2, len(domain)
	case u.req.Kind == requirement.KindFuzz:
		repeats = 1
	}
	cwd, err := s.workdir(bundle, subject.Label, u.req, "scenario", recorded)
	if err != nil {
		return Outcome{}, err
	}
	limit := timeoutFor(u.req, effort) * time.Duration(repeats)
	run, err := s.execute(ctx, u.binary, cwd, limit, nil,
		"-test.run", "^"+u.req.Func+"$",
		"-test.count", strconv.Itoa(repeats),
		"-test.timeout", limit.String(),
	)
	if err != nil {
		return Outcome{}, err
	}
	stdout, confirmed := u.binary.confirmed(run.Stdout)
	stream := tool.ParseTestStream(stdout, u.req.Func)
	outcome.Transcript = stream.Output
	outcome.Runs, outcome.Failures = counted(stream.Passed, stream.Failed, stream.Finished, run.ExitCode)
	switch {
	case outcome.Failures > 0 && outcome.Failures == outcome.Runs:
		outcome.State = Failed
	case outcome.Failures > 0:
		outcome.State = Intermittent
	case stream.Passed > 0 && !confirmed:
		outcome.State = Unconfirmed
		outcome.Detail = "the process printed a passing result and ended without the test framework reporting one"
	case stream.Passed > 0:
		outcome.State = Passed
	case stream.Skipped > 0:
		outcome.State = Skipped
		outcome.Detail = "the evaluator skipped itself, so it judged nothing"
	default:
		outcome.State = Absent
		outcome.Detail = "no function named " + u.req.Func + " is in the evaluator's build"
	}
	if outcome.Failures > 0 {
		outcome.Class, outcome.Observed = describe(stream.Output, run.Stderr)
		input, found, err := replayed(cwd, u.req, stream.FailedSubtests)
		if err != nil {
			return Outcome{}, err
		}
		if found {
			outcome.Counterexample = &input
		}
		if found && outcome.Class == ClassAssertion {
			outcome.Class = ClassCounterexample
		}
	}
	return outcome, nil
}

// counted is the number of runs a process made and how many of them failed,
// from its result lines and its exit code together.
func counted(passed, failed int, finished bool, exit int) (runs, failures int) {
	runs, failures = passed+failed, failed
	switch {
	case exit == 0 || failed > 0:
	case finished:
		// Every run reported a pass and the process still failed, after the
		// last of them: a race the detector reported on the way out, a
		// goroutine that panicked late. No one run can be blamed, so none of
		// them is counted as a pass.
		runs = max(1, runs)
		failures = runs
	default:
		// A binary that died inside a run never wrote that run's result line,
		// so the run it died in is counted here or it would be counted nowhere.
		runs++
		failures++
	}
	return runs, failures
}

// replayed names the first replayed input that broke a fuzz evaluator, so the
// failure carries the input and not only the fact. The input is read from the
// directory the evaluator ran in, which holds every file it was replayed from:
// the ones this run recorded and the ones the bundle keeps as its corpus. A
// failure on a seed the evaluator adds for itself has none to carry: the seed
// is in its source.
func replayed(cwd string, req requirement.Requirement, failed []string) (_ Counterexample, found bool, err error) {
	if len(failed) == 0 {
		return Counterexample{}, false, nil
	}
	root, err := os.OpenRoot(cwd)
	if err != nil {
		return Counterexample{}, false, fmt.Errorf("opening the evaluator's directory: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	for _, name := range failed {
		file := path.Join("testdata", "fuzz", req.Func, path.Base(name))
		content, readErr := root.ReadFile(file)
		if errors.Is(readErr, fs.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return Counterexample{}, false, fmt.Errorf("reading the input that broke %s: %w", req.ID, readErr)
		}
		return Counterexample{File: file, Content: string(content)}, true, nil
	}
	return Counterexample{}, false, nil
}

// search is what one worker's exploration found.
type search struct {
	seed           int
	executions     int64
	incomplete     bool
	class          Class
	observed       []string
	counterexample *Counterexample
}

// minimiseExecutions bounds the engine's shrinking of a failing input under a
// count budget, so that two runs shrink to the same input.
const minimiseExecutions = 2000

// search runs the binary's fuzzing engine on one evaluator, from one seed, in
// a directory of its own, and collects the minimised input it wrote if the
// evaluator rejected one.
func (s *Session) search(
	ctx context.Context, bundle requirement.Bundle, subject Subject, effort Effort, u unit, j job,
) (search, error) {
	result := search{seed: seedFor(u.req.ID, j.worker)}
	// The search starts from everything the replay already passed, so that it
	// spends its budget away from the edges rather than rediscovering them.
	recorded := append(boundaryInputs(bundle, u.req), effort.Recorded[u.req.ID]...)
	cwd, err := s.workdir(bundle, subject.Label, u.req, "worker-"+strconv.Itoa(j.worker), recorded)
	if err != nil {
		return search{}, err
	}
	cache, err := s.dir(subject.Label, "fuzzcache", u.req.ID, strconv.Itoa(j.worker))
	if err != nil {
		return search{}, err
	}
	limit := timeoutFor(u.req, effort)
	minimise := strconv.Itoa(minimiseExecutions) + "x"
	if !j.budget.Reproducible() {
		limit += j.budget.Duration
		minimise = "10s"
	}
	run, err := s.execute(ctx, u.binary, cwd, limit,
		[]string{"GODEBUG=fuzzseed=" + strconv.Itoa(result.seed)},
		"-test.run", "^$",
		"-test.fuzz", "^"+u.req.Func+"$",
		"-test.fuzztime", j.budget.String(),
		"-test.fuzzminimizetime", minimise,
		"-test.fuzzcachedir", cache,
		"-test.parallel", "1",
		"-test.timeout", "0",
	)
	if err != nil {
		return search{}, err
	}
	stdout, confirmed := u.binary.confirmed(run.Stdout)
	log := tool.ParseFuzzLog(stdout + run.Stderr)
	result.executions = log.Executions
	if log.FailingInput == "" {
		// A search that found nothing has to have ended as the engine ends
		// one. A process that stopped any other way searched less than it was
		// asked to, however little it printed about that.
		result.incomplete = run.TimedOut || run.ExitCode != 0 || !confirmed
		return result, nil
	}
	content, err := os.ReadFile(filepath.Join(cwd, filepath.FromSlash(log.FailingInput)))
	if err != nil {
		return search{}, fmt.Errorf("reading the failing input the fuzzing engine wrote: %w", err)
	}
	stream := tool.ParseTestStream(stdout, u.req.Func)
	result.class, result.observed = describe(stream.Output, run.Stderr)
	if result.class == ClassAssertion {
		result.class = ClassCounterexample
	}
	result.counterexample = &Counterexample{
		File: filepath.ToSlash(log.FailingInput), Content: string(content), Seed: result.seed,
	}
	return result, nil
}

// execution is one finished process.
type execution struct {
	tool.Result
	// TimedOut says the process was stopped by the run rather than ending on
	// its own.
	TimedOut bool
}

// execute runs an evaluator binary with the arguments every run shares.
//
// The environment is built here and not inherited. An evaluator links the code
// under judgement, and that code has no business reading the operator's
// tokens; what it gets is a path, a home and a temporary directory that belong
// to this run.
func (s *Session) execute(
	ctx context.Context, bin binary, cwd string, limit time.Duration, env []string, args ...string,
) (execution, error) {
	home, err := s.dir("home")
	if err != nil {
		return execution{}, err
	}
	tmp, err := s.dir("tmp")
	if err != nil {
		return execution{}, err
	}
	environment := []string{"HOME=" + home, "TMPDIR=" + tmp}
	for _, name := range []string{"PATH", "SystemRoot", "LANG", "TZ"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	environment = append(environment, bin.env...)
	environment = append(environment, env...)

	runCtx, cancel := context.WithTimeout(ctx, limit+killGrace)
	defer cancel()
	full := append([]string{"-test.v=test2json", "-test.paniconexit0"}, args...)
	res, err := s.Runner.Run(runCtx, tool.Command{Dir: cwd, Name: bin.path, Args: full, Env: environment})
	if err != nil {
		// The run's own cancellation is a failure of the run. This process
		// outliving its bound is an observation about the evaluator.
		if ctx.Err() == nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return execution{Result: res, TimedOut: true}, nil
		}
		return execution{}, err
	}
	return execution{Result: res}, nil
}

// workdir gives one run of an evaluator a directory of its own, holding the
// bundle's fixtures for its package and the inputs recorded for it.
//
// An evaluator runs here and not in the candidate's package directory for two
// reasons. Its fixtures are the bundle's, so an expected outcome cannot be
// replaced by a file of the same name in the tree; and the fuzzing engine
// writes a failing input below the working directory, which must never be the
// tree a verification promised not to write.
func (s *Session) workdir(
	bundle requirement.Bundle, label string, req requirement.Requirement, purpose string, recorded []Input,
) (string, error) {
	dir, err := s.dir(label, "run", req.ID, purpose)
	if err != nil {
		return "", err
	}
	for _, fixture := range bundle.Fixtures(req.Dir) {
		rel := fixture
		if req.Dir != "." {
			rel = strings.TrimPrefix(fixture, req.Dir+"/")
		}
		if err := copyInto(dir, filepath.FromSlash(rel), filepath.Join(bundle.Root, filepath.FromSlash(fixture))); err != nil {
			return "", err
		}
	}
	for _, input := range recorded {
		rel := filepath.Join("testdata", "fuzz", req.Func, filepath.Base(input.Name))
		if err := writeInto(dir, rel, []byte(input.Content)); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// describe classifies a failure and keeps the lines that say what was
// observed.
//
// The class comes from what the runtime and the testing package wrote, which
// is fixed text. The lines come from the evaluator, and they stop at the first
// goroutine dump: a dump is addresses and goroutine numbers, different every
// run, and a report built from it would never equal itself.
func describe(output, stderr string) (Class, []string) {
	class := ClassAssertion
	all := output + "\n" + stderr
	switch {
	case strings.Contains(all, "WARNING: DATA RACE"):
		class = ClassDataRace
	case strings.Contains(all, "panic: test timed out after"):
		class = ClassTimeout
	case strings.Contains(all, "all goroutines are asleep - deadlock!"),
		strings.Contains(all, "deadlock: all goroutines in bubble are blocked"),
		strings.Contains(all, "deadlock: main bubble goroutine has exited"):
		class = ClassDeadlock
	case strings.Contains(all, "panic: "), strings.Contains(all, "fatal error: "):
		class = ClassPanic
	}
	var observed []string
	for line := range strings.SplitSeq(all, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "goroutine ") || len(observed) == maxObserved {
			break
		}
		if trimmed == "" || noise(trimmed) || slices.Contains(observed, trimmed) {
			continue
		}
		observed = append(observed, trimmed)
	}
	return class, observed
}

// noise is what a test binary prints around a failure that says nothing about
// it: the fuzzing engine's progress, its advice, and the exit line.
func noise(line string) bool {
	for _, prefix := range []string{
		"fuzz: ", "warning: ", "exit status", "To re-run:", "go test -run=", "Failing input written to",
		"==================",
	} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
