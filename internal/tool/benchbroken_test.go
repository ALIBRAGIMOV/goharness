package tool

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// sequenceRunner answers one scripted result per call, in order, and keeps
// every command it was given.
type sequenceRunner struct {
	results []Result
	calls   []Command
}

func (s *sequenceRunner) Run(_ context.Context, cmd Command) (Result, error) {
	s.calls = append(s.calls, cmd)
	res := s.results[0]
	if len(s.results) > 1 {
		s.results = s.results[1:]
	}
	return res, nil
}

const panickingBenchStream = `{"Action":"start","Package":"example.com/lib"}
{"Action":"output","Package":"example.com/lib","Output":"goos: darwin\n"}
{"Action":"run","Package":"example.com/lib","Test":"BenchmarkFine"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkFine","Output":"BenchmarkFine-8   \t 1000000\t      1024 ns/op\t     256 B/op\t       4 allocs/op\n"}
{"Action":"run","Package":"example.com/lib","Test":"BenchmarkBroken"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkBroken","Output":"=== RUN   BenchmarkBroken\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkBroken","Output":"BenchmarkBroken\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkBroken","Output":"panic: cannot create context from nil parent\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkBroken","Output":"\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkBroken","Output":"goroutine 23 [running]:\n"}
{"Action":"output","Package":"example.com/lib","Output":"FAIL\texample.com/lib\t0.792s\n"}
{"Action":"fail","Package":"example.com/lib"}
`

const measuredBenchStream = `{"Action":"start","Package":"example.com/lib"}
{"Action":"run","Package":"example.com/lib","Test":"BenchmarkFine"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkFine","Output":"BenchmarkFine-8   \t 1000000\t      1024 ns/op\t     256 B/op\t       4 allocs/op\n"}
{"Action":"output","Package":"example.com/lib","Output":"PASS\n"}
{"Action":"pass","Package":"example.com/lib"}
`

// TestRunBenchmarksSkipsTheBenchmarkThatPanickedAndMeasuresTheRest pins the
// recovery: the benchmark that was running when the process died is named,
// skipped on the next run, and the rest of the package is measured.
func TestRunBenchmarksSkipsTheBenchmarkThatPanickedAndMeasuresTheRest(t *testing.T) {
	t.Parallel()
	runner := &sequenceRunner{results: []Result{
		{ExitCode: 2, Stdout: panickingBenchStream},
		{ExitCode: 0, Stdout: measuredBenchStream},
	}}
	run, err := RunBenchmarks(t.Context(), runner, ".", []string{"./lib"}, nil)
	if err != nil {
		t.Fatalf("RunBenchmarks: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("go test ran %d time(s), want 2: once to fail, once without the broken benchmark", len(runner.calls))
	}
	second := strings.Join(runner.calls[1].Args, " ")
	if !strings.Contains(second, "-skip ^(BenchmarkBroken)$") {
		t.Fatalf("the second run does not skip the broken benchmark: %s", second)
	}
	broken, ok := run.Broken["BenchmarkBroken"]
	if !ok || broken.Package != "example.com/lib" || broken.Output != "panic: cannot create context from nil parent" {
		t.Fatalf("broken = %+v, want BenchmarkBroken with its panic line", run.Broken)
	}
	if got := run.Results["BenchmarkFine"]; len(got.Samples) != 1 || got.Samples[0].NsPerOp != 1024 {
		t.Fatalf("BenchmarkFine was not measured on the second run: %+v", run.Results)
	}
}

// TestRunBenchmarksPaysForAKnownFailureOnce is the interleaving contract: a
// caller that passes the broken names back as skip gets one run, not two.
func TestRunBenchmarksPaysForAKnownFailureOnce(t *testing.T) {
	t.Parallel()
	runner := &sequenceRunner{results: []Result{{ExitCode: 0, Stdout: measuredBenchStream}}}
	if _, err := RunBenchmarks(t.Context(), runner, ".", []string{"./lib"}, []string{"BenchmarkBroken"}); err != nil {
		t.Fatalf("RunBenchmarks: %v", err)
	}
	if len(runner.calls) != 1 || !strings.Contains(strings.Join(runner.calls[0].Args, " "), "-skip ^(BenchmarkBroken)$") {
		t.Fatalf("calls = %+v", runner.calls)
	}
}

// TestRunBenchmarksQuotesTheOutputNotTheEventStream keeps a failure that
// names no benchmark readable: the error carries what go test printed, never
// the JSON envelope it was printed in.
func TestRunBenchmarksQuotesTheOutputNotTheEventStream(t *testing.T) {
	t.Parallel()
	stream := `{"Action":"start","Package":"example.com/lib"}
{"Action":"output","Package":"example.com/lib","Output":"# example.com/lib [example.com/lib.test]\n"}
{"Action":"output","Package":"example.com/lib","Output":"./lib_test.go:9:2: undefined: Missing\n"}
{"Action":"output","Package":"example.com/lib","Output":"FAIL\texample.com/lib [build failed]\n"}
{"Action":"fail","Package":"example.com/lib"}
`
	runner := &sequenceRunner{results: []Result{{ExitCode: 1, Stdout: stream}}}
	_, err := RunBenchmarks(t.Context(), runner, ".", []string{"./lib"}, nil)
	if err == nil {
		t.Fatal("a run that measured nothing and named no benchmark was accepted")
	}
	if !strings.Contains(err.Error(), "undefined: Missing") || strings.Contains(err.Error(), `"Action"`) {
		t.Fatalf("the error does not quote the output as printed: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("go test ran %d time(s); nothing to skip, so once", len(runner.calls))
	}
}

// splitBenchStream is what go test -json writes when a benchmark runs long
// enough for the converter to flush its name before its result: the line
// arrives as two output events, the name padded with a tab and then the
// measurements without it.
const splitBenchStream = `{"Action":"start","Package":"example.com/lib"}
{"Action":"run","Package":"example.com/lib","Test":"BenchmarkSlow"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkSlow","Output":"=== RUN   BenchmarkSlow\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkSlow","Output":"BenchmarkSlow\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkSlow","Output":"BenchmarkSlow-8   \t"}
{"Action":"run","Package":"example.com/other","Test":"BenchmarkElsewhere"}
{"Action":"output","Package":"example.com/other","Test":"BenchmarkElsewhere","Output":"BenchmarkElsewhere-8   \t"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkSlow","Output":"    2080\t     56325 ns/op\t   39910 B/op\t     121 allocs/op\n"}
{"Action":"output","Package":"example.com/other","Test":"BenchmarkElsewhere","Output":"     500\t      2048 ns/op\n"}
{"Action":"output","Package":"example.com/lib","Test":"BenchmarkFast","Output":"BenchmarkFast-8   \t 1000000\t      1024 ns/op\t     256 B/op\t       4 allocs/op\n"}
{"Action":"output","Package":"example.com/lib","Output":"PASS\n"}
{"Action":"pass","Package":"example.com/lib"}
`

// TestASplitResultLineIsStillOneSample holds the parser to every measurement
// the stream carries. A result whose name and numbers arrive in separate
// events, even with another package's output between them, is one sample of
// that benchmark; losing it leaves a comparison with fewer samples than it was
// promised, and a single disturbed sample then decides a verdict.
func TestASplitResultLineIsStillOneSample(t *testing.T) {
	t.Parallel()
	stream, err := parseBenchmarkStream(splitBenchStream)
	if err != nil {
		t.Fatalf("parseBenchmarkStream: %v", err)
	}
	want := map[string]BenchSample{
		"BenchmarkSlow":      {NsPerOp: 56325, BytesPerOp: 39910, AllocsPerOp: 121},
		"BenchmarkElsewhere": {NsPerOp: 2048},
		"BenchmarkFast":      {NsPerOp: 1024, BytesPerOp: 256, AllocsPerOp: 4},
	}
	for name, sample := range want {
		got := stream.results[name].Samples
		if len(got) != 1 || got[0] != sample {
			t.Errorf("%s = %+v, want the one sample %+v", name, got, sample)
		}
	}
	if len(stream.results) != len(want) {
		t.Errorf("results = %+v, want exactly %d benchmarks", stream.results, len(want))
	}
}

// TestRunBenchmarksNamedAsksForTheNamedBenchmarksAndNoFamily pins what a second
// measurement asks the go command for. A sub-benchmark is named level by
// level, so its siblings are not run with it: asked for through its parent
// alone, one suspect in a family of forty cost forty measurements a turn. And
// names of different depth are asked for in separate runs, because a pattern
// one level deeper than a benchmark selects its children and not the
// benchmark.
func TestRunBenchmarksNamedAsksForTheNamedBenchmarksAndNoFamily(t *testing.T) {
	t.Parallel()
	runner := &sequenceRunner{results: []Result{{ExitCode: 0, Stdout: measuredBenchStream}}}
	names := []string{"BenchmarkEncode/comment", "BenchmarkFine", "BenchmarkEncode/bool", "BenchmarkLog/Interface(Object)#01"}
	run, err := RunBenchmarksNamed(t.Context(), runner, ".", []string{"./lib"}, names)
	if err != nil {
		t.Fatalf("RunBenchmarksNamed: %v", err)
	}
	var asked []string
	for _, call := range runner.calls {
		for i, arg := range call.Args {
			if arg == "-bench" {
				asked = append(asked, call.Args[i+1])
			}
		}
	}
	want := []string{`^(BenchmarkFine)$`, `^(BenchmarkEncode|BenchmarkLog)$/^(Interface\(Object\)|bool|comment)$`}
	if !slices.Equal(asked, want) {
		t.Fatalf("asked for %q, want one run a depth: %q", asked, want)
	}
	if got := run.Results["BenchmarkFine"]; len(got.Samples) != len(want) {
		t.Fatalf("the runs were not merged into one result: %+v", run.Results)
	}
}
