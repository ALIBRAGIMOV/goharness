package tool

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// TestBuild describes one test binary to compile without running it.
type TestBuild struct {
	// Dir is the module root the build runs in, and Package the pattern of the
	// one package whose tests are compiled.
	Dir     string
	Package string
	// Overlay is a go build overlay file; empty builds the tree as it is.
	Overlay string
	Output  string
	Race    bool
	// Fuzz compiles with coverage instrumentation, which is what lets the
	// binary's own fuzzing engine be guided rather than blind.
	Fuzz bool
	// EveryError asks the compiler for all the errors in the package rather
	// than the first ten, for a caller that acts on each of them.
	EveryError bool
}

// TestBinary is the result of a build that the toolchain was able to attempt.
type TestBinary struct {
	// Built is false when the package or its tests did not compile; Problem is
	// then the start of what the compiler said, and Output all of it.
	Built   bool
	Problem string
	Output  string
}

// raceUnsupported are the two ways the go command declines -race: a platform
// without the detector, and a build without cgo on a platform that needs it.
func raceUnsupported(stderr string) bool {
	return strings.Contains(stderr, "-race requires cgo") ||
		strings.Contains(stderr, "-race is only supported on") ||
		strings.Contains(stderr, "-race is not supported on")
}

// ErrRaceUnsupported reports a toolchain that cannot build with the race
// detector here, so a caller can build without it and say so.
var ErrRaceUnsupported = errors.New("the race detector is not available in this build configuration")

// BuildTestBinary compiles one package's test binary to Output.
//
// A package that does not compile is an answer and not an error: the caller
// asked whether these tests build against this tree. An error means the
// toolchain could not be asked.
func BuildTestBinary(ctx context.Context, runner Runner, build TestBuild) (TestBinary, error) {
	args := []string{"test", "-c", "-vet=off", "-o", build.Output}
	if build.Race {
		args = append(args, "-race")
	}
	if build.Fuzz {
		args = append(args, "-fuzz=.")
	}
	if build.Overlay != "" {
		args = append(args, "-overlay", build.Overlay)
	}
	if build.EveryError {
		args = append(args, "-gcflags=-e")
	}
	args = append(args, build.Package)
	res, err := runner.Run(ctx, Command{Dir: build.Dir, Name: "go", Args: args})
	if err != nil {
		return TestBinary{}, err
	}
	if res.ExitCode != 0 {
		if build.Race && raceUnsupported(res.Stderr) {
			return TestBinary{}, ErrRaceUnsupported
		}
		output := res.Stderr + res.Stdout
		return TestBinary{Problem: strings.TrimSpace(firstLines(output, 20)), Output: output}, nil
	}
	if _, statErr := os.Stat(build.Output); statErr != nil {
		if errors.Is(statErr, fs.ErrNotExist) {
			return TestBinary{Problem: "the package has no test files to build"}, nil
		}
		return TestBinary{}, fmt.Errorf("looking for the built test binary: %w", statErr)
	}
	return TestBinary{Built: true}, nil
}

// BuildProgram compiles one main package to output. Like BuildTestBinary, a
// program that does not compile is an answer.
func BuildProgram(ctx context.Context, runner Runner, dir, pkg, overlay, output string) (TestBinary, error) {
	args := []string{"build", "-o", output}
	if overlay != "" {
		args = append(args, "-overlay", overlay)
	}
	args = append(args, pkg)
	res, err := runner.Run(ctx, Command{Dir: dir, Name: "go", Args: args})
	if err != nil {
		return TestBinary{}, err
	}
	if res.ExitCode != 0 {
		return TestBinary{Problem: strings.TrimSpace(firstLines(res.Stderr+res.Stdout, 20))}, nil
	}
	return TestBinary{Built: true}, nil
}

// frameMarker precedes every line the testing package itself writes when a
// binary runs with -test.v=test2json. A line without it is something the code
// under test printed, whatever it looks like.
//
// errorOpen and errorClose bracket what a test reported through Error or
// Fatal in the same mode. They mark a kind of output and carry none of it, so
// they are dropped from the text a reader is shown.
const (
	frameMarker = "\x16"
	errorOpen   = "\x0f"
	errorClose  = "\x0e"
)

// TestStream is what one run of a test binary reported about one top-level
// test.
type TestStream struct {
	Passed  int
	Failed  int
	Skipped int
	// Finished says the binary wrote its closing PASS or FAIL line, so it
	// reached the end of its run rather than dying inside it.
	Finished bool
	// Output is everything that was not framing: what the test logged, and
	// whatever the code under it printed.
	Output string
	// FailedSubtests names the subtests of the test that failed, without the
	// test's own name. For a fuzz function these are the corpus entries that
	// broke it.
	FailedSubtests []string
}

// ParseTestStream reads the standard output of a test binary that ran with
// -test.v=test2json and counts the completed runs of the named top-level test.
//
// Only marked lines count as framing. A binary that prints "--- PASS" from its
// own code has printed a line of output, and a result is never read from one.
func ParseTestStream(stdout, name string) TestStream {
	var stream TestStream
	var output strings.Builder
	unmark := strings.NewReplacer(errorOpen, "", errorClose, "")
	for line := range strings.SplitSeq(stdout, "\n") {
		frame, marked := strings.CutPrefix(line, frameMarker)
		if !marked {
			output.WriteString(unmark.Replace(line))
			output.WriteByte('\n')
			continue
		}
		switch {
		case frame == "PASS" || frame == "FAIL":
			stream.Finished = true
		case resultFor(frame, "--- PASS: ", name):
			stream.Passed++
		case resultFor(frame, "--- FAIL: ", name):
			stream.Failed++
		case resultFor(frame, "--- SKIP: ", name):
			stream.Skipped++
		default:
			if sub, ok := strings.CutPrefix(strings.TrimSpace(frame), "--- FAIL: "+name+"/"); ok {
				sub, _, _ = strings.Cut(sub, " (")
				stream.FailedSubtests = append(stream.FailedSubtests, sub)
			}
		}
	}
	stream.Output = strings.TrimRight(output.String(), "\n")
	return stream
}

// resultFor reports a top-level result line for one test: the prefix at the
// start of the line, the name, and then the elapsed time in parentheses. A
// subtest's line is indented and so never matches.
func resultFor(frame, prefix, name string) bool {
	rest, ok := strings.CutPrefix(frame, prefix)
	if !ok {
		return false
	}
	return strings.HasPrefix(rest, name+" (")
}

// FuzzLog is what a fuzzing run of a test binary reported.
type FuzzLog struct {
	// Executions is how many inputs the engine ran, read from its last progress
	// line; zero when it printed none.
	Executions int64
	// FailingInput is the path, relative to the directory the binary ran in, of
	// the minimised input the engine wrote when the target failed. Empty when
	// it found none.
	FailingInput string
}

// ParseFuzzLog reads the output of a test binary that ran with -test.fuzz.
func ParseFuzzLog(output string) FuzzLog {
	var log FuzzLog
	for _, match := range regexp.MustCompile(`execs: (\d+)`).FindAllStringSubmatch(output, -1) {
		if n, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			log.Executions = max(log.Executions, n)
		}
	}
	if match := regexp.MustCompile(`Failing input written to (\S+)`).FindStringSubmatch(output); match != nil {
		log.FailingInput = match[1]
	}
	return log
}

// SuiteStream is what one run of a test binary reported about every top-level
// test it ran.
type SuiteStream struct {
	// Passed, Failed and Skipped name the top-level tests by result, each once
	// per completed run and in the order the results were written. A test that
	// passed with every one of its subtests skipped is among the skipped: the
	// testing package passes it, and nothing in it ran.
	Passed  []string
	Failed  []string
	Skipped []string
	// Finished says the binary wrote its closing PASS or FAIL line.
	Finished bool
	// Unfinished names the top-level test that had started and had no result
	// when the output ended: the one a dying process died in. Empty for a
	// binary that finished, and for one that died between tests.
	Unfinished string
}

// ParseSuiteStream reads the standard output of a test binary that ran with
// -test.v=test2json and collects the result of every top-level test. Like
// ParseTestStream it reads marked lines only.
func ParseSuiteStream(stdout string) SuiteStream {
	var (
		stream  SuiteStream
		results []testResult
	)
	subtests := map[string]string{}
	for line := range strings.SplitSeq(stdout, "\n") {
		frame, marked := strings.CutPrefix(line, frameMarker)
		if !marked {
			continue
		}
		switch {
		case frame == "PASS" || frame == "FAIL":
			stream.Finished = true
		case topLevel(frame, "=== RUN   ", &stream.Unfinished):
		case topLevel(frame, "=== CONT  ", &stream.Unfinished):
		case paused(frame, &stream.Unfinished):
		default:
			// A subtest's result is indented when it is printed below its
			// parent's, and not when it is written as the subtest ends.
			result, ok := resultOf(strings.TrimLeft(frame, " "))
			if !ok {
				continue
			}
			if strings.Contains(result.name, "/") {
				subtests[result.name] = result.outcome
				continue
			}
			results = append(results, result)
			if stream.Unfinished == result.name {
				stream.Unfinished = ""
			}
		}
	}
	if stream.Finished {
		stream.Unfinished = ""
	}
	hollow := ranNothing(subtests)
	for _, result := range results {
		switch {
		case result.outcome == "FAIL":
			stream.Failed = append(stream.Failed, result.name)
		case result.outcome == "SKIP", hollow[result.name]:
			stream.Skipped = append(stream.Skipped, result.name)
		default:
			stream.Passed = append(stream.Passed, result.name)
		}
	}
	return stream
}

// testResult is one result line of a test binary.
type testResult struct {
	name    string
	outcome string
}

// resultOf reads a "--- PASS: Name (0.00s)" line.
func resultOf(frame string) (testResult, bool) {
	for _, outcome := range []string{"PASS", "FAIL", "SKIP"} {
		rest, ok := strings.CutPrefix(frame, "--- "+outcome+": ")
		if !ok {
			continue
		}
		name, _, found := strings.Cut(rest, " (")
		return testResult{name: name, outcome: outcome}, found
	}
	return testResult{}, false
}

// ranNothing returns the top-level tests that have subtests and none that
// ran: every subtest with no subtests of its own was skipped. A subtest that
// holds others passes when they all skip, as its parent does, so only the
// innermost ones say whether anything ran.
func ranNothing(subtests map[string]string) map[string]bool {
	holds := map[string]bool{}
	for name := range subtests {
		for i, r := range name {
			if r == '/' {
				holds[name[:i]] = true
			}
		}
	}
	skipped, ran := map[string]bool{}, map[string]bool{}
	for name, outcome := range subtests {
		if holds[name] {
			continue
		}
		top, _, _ := strings.Cut(name, "/")
		if outcome == "SKIP" {
			skipped[top] = true
		} else {
			ran[top] = true
		}
	}
	for top := range ran {
		delete(skipped, top)
	}
	return skipped
}

// topLevel records the name on a frame that starts a top-level test. A
// subtest's name holds a slash and is not one.
func topLevel(frame, prefix string, started *string) bool {
	name, ok := strings.CutPrefix(frame, prefix)
	if !ok || strings.Contains(name, "/") {
		return false
	}
	*started = strings.TrimSpace(name)
	return true
}

// paused clears the test in progress when that test parks itself to run in
// parallel later. It is not the one a process that ends now ended in.
func paused(frame string, started *string) bool {
	name, ok := strings.CutPrefix(frame, "=== PAUSE ")
	if !ok {
		return false
	}
	if *started == strings.TrimSpace(name) {
		*started = ""
	}
	return true
}
