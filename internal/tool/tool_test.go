package tool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/toolcache"
)

type stubRunner struct {
	result Result
	err    error
	last   Command
}

func (s *stubRunner) Run(_ context.Context, cmd Command) (Result, error) {
	s.last = cmd
	return s.result, s.err
}

func TestParseGolangciVersion(t *testing.T) {
	cases := map[string]string{
		"golangci-lint has version 2.12.2 built with go1.26.4 from (unknown)": "2.12.2",
		"golangci-lint has version v2.12.2 built with go1.26.4":               "2.12.2",
		"golangci-lint has version 1.64.8":                                    "1.64.8",
		"nothing useful here":                                                 "",
	}
	for in, want := range cases {
		if got := parseGolangciVersion(in); got != want {
			t.Errorf("parseGolangciVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveVersionRejectsNonZeroExit(t *testing.T) {
	runner := &stubRunner{result: Result{ExitCode: 3, Stderr: "boom"}}
	if _, err := (Golangci{Path: "x"}).ResolveVersion(t.Context(), runner); err == nil {
		t.Fatal("a failing --version was accepted")
	}
}

func TestMatchesPin(t *testing.T) {
	if !(Golangci{Version: GolangciLintPin}).MatchesPin() {
		t.Fatal("the pinned version does not match itself")
	}
	if (Golangci{Version: "2.12.1"}).MatchesPin() {
		t.Fatal("a different version matched the pin")
	}
}

func TestRunGolangciTreatsExitOneAsFindings(t *testing.T) {
	runner := &stubRunner{result: Result{
		ExitCode: 1,
		Stdout:   `{"Issues":[{"FromLinter":"errcheck","Text":"boom","Pos":{"Filename":"a.go","Line":3,"Column":4}}]}`,
	}}
	issues, err := RunGolangci(t.Context(), runner, Golangci{Path: "x", Version: GolangciLintPin}, ".", "cfg", []string{"./..."})
	if err != nil {
		t.Fatalf("RunGolangci: %v", err)
	}
	if len(issues) != 1 || issues[0].FromLinter != "errcheck" || issues[0].Pos.Line != 3 {
		t.Fatalf("issues = %+v", issues)
	}
}

// TestRunGolangciTreatsUnreadableExportDataAsAToolFailure covers a linter built
// with an older Go than the toolchain that compiled the packages. Its typecheck
// rows say nothing about the code, so they must leave as a failure of the tool.
func TestRunGolangciTreatsUnreadableExportDataAsAToolFailure(t *testing.T) {
	runner := &stubRunner{result: Result{
		ExitCode: 1,
		Stdout: `{"Issues":[{"FromLinter":"typecheck","Text":"could not import os (could not import internal/cpu ` +
			`(-: could not load export data: internal error in importing \"internal/cpu\" (cannot decode ` +
			`\"internal/cpu\", export data version 5 is greater than maximum supported version 4)))",` +
			`"Pos":{"Filename":"lib/lib.go","Line":3,"Column":8}}]}`,
	}}
	issues, err := RunGolangci(t.Context(), runner, Golangci{Path: "x", Version: GolangciLintPin}, ".", "cfg", []string{"./..."})
	if err == nil {
		t.Fatalf("an unreadable export format was reported as %d finding(s) about the code", len(issues))
	}
	if !strings.Contains(err.Error(), "export data") || !strings.Contains(err.Error(), GolangciLintPin) {
		t.Fatalf("the failure does not say what the tool could not read: %v", err)
	}
}

// TestRunGolangciKeepsARealTypeErrorAsAFinding is the guard: code that does not
// type-check is a fact about the code, and it stays a finding.
func TestRunGolangciKeepsARealTypeErrorAsAFinding(t *testing.T) {
	runner := &stubRunner{result: Result{
		ExitCode: 1,
		Stdout:   `{"Issues":[{"FromLinter":"typecheck","Text":"undefined: missing","Pos":{"Filename":"a.go","Line":5,"Column":2}}]}`,
	}}
	issues, err := RunGolangci(t.Context(), runner, Golangci{Path: "x", Version: GolangciLintPin}, ".", "cfg", []string{"./..."})
	if err != nil {
		t.Fatalf("a real type error became a tool failure: %v", err)
	}
	if len(issues) != 1 || issues[0].FromLinter != "typecheck" {
		t.Fatalf("issues = %+v", issues)
	}
}

// TestRunTestsLeavesTheTimeLimitToTheRun keeps go test's default ten minutes
// per binary from failing a package that is only slow. Under a run deadline
// the deadline is the limit; without one, go test keeps its own.
func TestRunTestsLeavesTheTimeLimitToTheRun(t *testing.T) {
	bounded, cancel := context.WithTimeout(t.Context(), time.Hour)
	defer cancel()
	runner := &stubRunner{result: Result{Stdout: `{"Action":"pass","Package":"example.com/x"}`}}
	if _, err := RunTests(bounded, runner, ".", []string{"./..."}, []string{"-race"}); err != nil {
		t.Fatalf("RunTests: %v", err)
	}
	if !slices.Contains(runner.last.Args, "-timeout=0") {
		t.Errorf("under a run deadline go test was left its own limit: %v", runner.last.Args)
	}
	if _, err := RunTests(t.Context(), runner, ".", []string{"./..."}, nil); err != nil {
		t.Fatalf("RunTests: %v", err)
	}
	if slices.ContainsFunc(runner.last.Args, func(arg string) bool { return strings.HasPrefix(arg, "-timeout") }) {
		t.Errorf("without a run deadline go test lost its own limit: %v", runner.last.Args)
	}
}

func TestRunGolangciTreatsOtherExitCodesAsToolFailures(t *testing.T) {
	runner := &stubRunner{result: Result{ExitCode: 3, Stderr: "internal error"}}
	if _, err := RunGolangci(t.Context(), runner, Golangci{Path: "x"}, ".", "cfg", []string{"./..."}); err == nil {
		t.Fatal("exit code 3 was not reported as a tool failure")
	}
}

func TestParseVetJSON(t *testing.T) {
	stream := `{
  "example.com/x": {
    "printf": [
      {"posn": "/tmp/x/b.go:6:14", "message": "wrong type"}
    ]
  }
}`
	diags, err := parseVetJSON(stream)
	if err != nil {
		t.Fatalf("parseVetJSON: %v", err)
	}
	if len(diags) != 1 {
		t.Fatalf("diags = %+v", diags)
	}
	got := diags[0]
	if got.Package != "example.com/x" || got.Analyzer != "printf" ||
		got.File != "/tmp/x/b.go" || got.Line != 6 || got.Column != 14 {
		t.Fatalf("diagnostic = %+v", got)
	}
}

func TestParseTestJSONKeepsOnlyLeafFailures(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"output","Package":"p","Test":"TestA","Output":"    a_test.go:9: got 1 want 2\n"}`,
		`{"Action":"fail","Package":"p","Test":"TestA"}`,
		`{"Action":"fail","Package":"p"}`,
		`{"Action":"fail","Package":"q"}`,
	}, "\n")
	run, err := parseTestJSON(stream)
	failures := run.Failures
	if err != nil {
		t.Fatalf("parseTestJSON: %v", err)
	}
	if len(failures) != 2 {
		t.Fatalf("failures = %+v, want the named failure plus the package with no named failure", failures)
	}
	if failures[0].Test != "TestA" || !strings.Contains(failures[0].Output, "got 1 want 2") {
		t.Fatalf("first failure = %+v", failures[0])
	}
	if failures[1].Package != "q" || failures[1].Test != "" {
		t.Fatalf("second failure = %+v", failures[1])
	}
}

// TestTheTestsThatStartedAreReadFromTheStream pins what the run knows of a
// test apart from whether it failed: that go test started it. A package that
// reports a pass with no test started has run nothing, and only this tells
// that from a suite that passed.
func TestTheTestsThatStartedAreReadFromTheStream(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"p"}`,
		`{"Action":"run","Package":"p","Test":"TestA"}`,
		`{"Action":"run","Package":"p","Test":"TestA/sub"}`,
		`{"Action":"pass","Package":"p","Test":"TestA"}`,
		`{"Action":"run","Package":"p","Test":"TestB"}`,
		`{"Action":"skip","Package":"p","Test":"TestB"}`,
		`{"Action":"pass","Package":"p"}`,
		`{"Action":"start","Package":"q"}`,
		`{"Action":"pass","Package":"q"}`,
	}, "\n")
	run, err := parseTestJSON(stream)
	if err != nil {
		t.Fatalf("parseTestJSON: %v", err)
	}
	if !run.Ran("p", "TestA") || !run.Ran("p", "TestB") {
		t.Errorf("started = %v, want both top-level tests of p, a skipped one included", run.Started)
	}
	if run.Ran("p", "TestA/sub") || run.Ran("q", "TestA") || len(run.Started["q"]) != 0 {
		t.Errorf("started = %v, want no subtest and nothing in the package that started none", run.Started)
	}

	died := strings.Join([]string{
		`{"Action":"run","Package":"p","Test":"TestA"}`,
		`{"Action":"output","Package":"p","Test":"TestA","Output":"--- FAIL: TestA (0.00s)\n"}`,
		`{"Action":"output","Package":"p","Test":"TestA","Output":"panic: boom\n"}`,
		`{"Action":"fail","Package":"p","Test":"TestA"}`,
		`{"Action":"output","Package":"p","Output":"FAIL\tp\t0.01s\n"}`,
		`{"Action":"fail","Package":"p"}`,
		`{"Action":"run","Package":"q","Test":"TestB"}`,
		`{"Action":"fail","Package":"q","Test":"TestB"}`,
		`{"Action":"output","Package":"q","Output":"FAIL\n"}`,
		`{"Action":"output","Package":"q","Output":"FAIL\tq\t0.01s\n"}`,
		`{"Action":"fail","Package":"q"}`,
		`{"Action":"fail","Package":"r","FailedBuild":"r"}`,
	}, "\n")
	cut, err := parseTestJSON(died)
	if err != nil {
		t.Fatalf("parseTestJSON: %v", err)
	}
	if !cut.Cut["p"] || cut.Cut["q"] || !cut.Cut["r"] {
		t.Errorf("cut = %v, want the binary that died in a test and the one that did not build, "+
			"and not the one that ran to its end and failed", cut.Cut)
	}

	var merged TestRun
	merged.Merge(run)
	merged.Merge(TestRun{Started: map[string]map[string]bool{"q": {"TestC": true}}, Failures: []TestFailure{{Package: "q"}}})
	if !merged.Ran("p", "TestA") || !merged.Ran("q", "TestC") || len(merged.Failures) != 1 {
		t.Errorf("merged = %+v, want both invocations' tests and the one failure", merged)
	}
}

func TestSplitPosition(t *testing.T) {
	file, line, col := splitPosition("/a/b.go:12:34")
	if file != "/a/b.go" || line != 12 || col != 34 {
		t.Fatalf("got %q %d %d", file, line, col)
	}
	if file, line, col := splitPosition("plain.go"); file != "plain.go" || line != 0 || col != 0 {
		t.Fatalf("got %q %d %d", file, line, col)
	}
}

func TestStrictConfigDigestNamesTheEmbeddedBytes(t *testing.T) {
	sum := sha256.Sum256(StrictConfig())
	if got, want := StrictConfigDigest(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("StrictConfigDigest() = %s, want the digest of the embedded bytes %s", got, want)
	}
}

func TestStrictConfigIsIndependentPerCall(t *testing.T) {
	first := StrictConfig()
	if len(first) == 0 {
		t.Fatal("embedded config is empty")
	}
	first[0] = 'X'
	if StrictConfig()[0] == 'X' {
		t.Fatal("StrictConfig handed out a mutable view of the embedded bytes")
	}
}

func TestExecRunnerReportsExitCodeWithoutError(t *testing.T) {
	res, err := ExecRunner{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "echo hi; exit 7"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 7 || strings.TrimSpace(res.Stdout) != "hi" {
		t.Fatalf("result = %+v", res)
	}
}

func TestExecRunnerReportsStartFailureAsError(t *testing.T) {
	if _, err := (ExecRunner{}).Run(t.Context(), Command{Name: "goharness-no-such-binary"}); err == nil {
		t.Fatal("a missing executable was not reported as an error")
	}
}

// TestDiscoveryFallsThroughACorruptCacheEntry documents the chosen behaviour:
// a cached binary whose hash no longer matches its manifest is never executed,
// discovery continues to PATH, and the reason travels with the result so the
// corruption is visible rather than silent. The version pin still applies to
// whatever is found next, so falling through can never trust a wrong binary.
func TestDiscoveryFallsThroughACorruptCacheEntry(t *testing.T) {
	root := t.TempDir()
	t.Setenv(GolangciLintEnvVar, "")
	t.Setenv(toolcache.EnvCacheRoot, root)

	cache := toolcache.OpenAt(root)
	binary := []byte("cached linter")
	blob, err := cache.WriteBlob(binary, 0o700)
	if err != nil {
		t.Fatalf("seeding the blob: %v", err)
	}
	manifest := toolcache.ToolManifest{
		Tool: toolcache.ToolGolangci, Version: GolangciLintPin,
		Platform: toolcache.CurrentPlatform(),
		// A binary hash the payload does not match, as if something rewrote it.
		BinarySHA256: strings.Repeat("0", 64), Blob: blob,
	}
	if err := cache.WriteToolManifest(manifest); err != nil {
		t.Fatalf("seeding the manifest: %v", err)
	}

	discovered, err := DiscoverGolangci(t.TempDir())
	if discovered.Source == "goharness cache" {
		t.Fatal("a corrupt cache entry was selected for execution")
	}
	if err == nil && discovered.Note == "" {
		t.Fatalf("discovery fell through silently: %+v", discovered)
	}
	note := discovered.Note
	if err != nil {
		note = err.Error()
	}
	if !strings.Contains(note, "does not match its manifest checksum") {
		t.Fatalf("the rejection reason is not surfaced: %q", note)
	}
}

// TestDiscoveryRejectsABinaryThatIsNotThePinnedRelease is the closure for the
// oldest hole in tool discovery: a cache entry, a repository-local file, or a
// PATH hit that is internally consistent and still not the release the harness
// pins. Only the sha256 of the bytes decides.
func TestDiscoveryRejectsABinaryThatIsNotThePinnedRelease(t *testing.T) {
	root := t.TempDir()
	t.Setenv(GolangciLintEnvVar, "")
	t.Setenv(toolcache.EnvCacheRoot, root)

	cache := toolcache.OpenAt(root)
	blob, err := cache.WriteBlob([]byte("a linter that is not the pinned release"), 0o700)
	if err != nil {
		t.Fatalf("seeding the blob: %v", err)
	}
	if err := cache.WriteToolManifest(toolcache.ToolManifest{
		Tool: toolcache.ToolGolangci, Version: GolangciLintPin,
		Platform: toolcache.CurrentPlatform(), BinarySHA256: blob, Blob: blob,
	}); err != nil {
		t.Fatalf("seeding the manifest: %v", err)
	}

	discovered, err := DiscoverGolangci(t.TempDir())
	if discovered.Source == "goharness cache" {
		t.Fatal("a binary that is not the pinned release was selected for execution")
	}
	note := discovered.Note
	if err != nil {
		note = err.Error()
	}
	if !strings.Contains(note, "is not the pinned release") {
		t.Fatalf("the rejection reason is not surfaced: %q", note)
	}
}

// TestDiscoveryAcceptsThePinnedRelease is the false-positive guard: the real
// provisioned binary must still be usable, or the harness would reject every
// linter in existence.
func TestDiscoveryAcceptsThePinnedRelease(t *testing.T) {
	repoRoot, ok := repositoryWithTools()
	if !ok {
		t.Skip("pinned golangci-lint not found at .tools/golangci-lint; run `goharness setup`")
	}
	t.Setenv(GolangciLintEnvVar, "")
	t.Setenv(toolcache.EnvCacheRoot, t.TempDir())

	discovered, err := DiscoverGolangci(repoRoot)
	if err != nil {
		t.Fatalf("DiscoverGolangci: %v", err)
	}
	if discovered.Source != GolangciLintLocalPath {
		t.Fatalf("source = %q, want %s", discovered.Source, GolangciLintLocalPath)
	}
	pinned, _ := toolcache.GolangciBinarySum(toolcache.CurrentPlatform())
	if discovered.SHA256 != pinned {
		t.Fatalf("accepted sha256 %q, pinned %q", discovered.SHA256, pinned)
	}
}

// repositoryWithTools walks up to the checkout that carries a provisioned
// linter, which is where the acceptance case gets a real release to hash.
func repositoryWithTools() (string, bool) {
	dir, err := os.Getwd()
	if err != nil {
		return "", false
	}
	for {
		if info, statErr := os.Stat(filepath.Join(dir, GolangciLintLocalPath)); statErr == nil && !info.IsDir() {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func TestVerificationEnvStripsWhatCouldChangeAVerdict(t *testing.T) {
	base := []string{
		"GOFLAGS=-run=NoTestHasThisName",
		"GOTOOLCHAIN=go1.99.0",
		"GOHARNESS_CACHE=/tmp/poison",
		"GOPRIVATE=example.com/private",
		"PATH=/usr/bin",
	}
	env := VerificationEnv(base)
	for _, unwanted := range []string{"GOFLAGS=", "GOHARNESS_CACHE=", "GOTOOLCHAIN=go1.99.0"} {
		if slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, unwanted) }) {
			t.Fatalf("%s survived sanitisation: %v", unwanted, env)
		}
	}
	for _, required := range []string{"GOPRIVATE=example.com/private", "PATH=/usr/bin", ForcedToolchain} {
		if !slices.Contains(env, required) {
			t.Fatalf("%s was not passed through: %v", required, env)
		}
	}
}

// TestCompareGoVersionsOrdersNumerically covers the comparison a security floor
// rests on. go1.26.10 is newer than go1.26.9 and sorts before it as text, so a
// string comparison would call a patched host older than the floor it satisfies
// and turn a clean scan inconclusive.
func TestCompareGoVersionsOrdersNumerically(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
	}{
		{"go1.26.4", "go1.26.6", -1},
		{"go1.26.6", "go1.26.4", 1},
		{"go1.26.6", "go1.26.6", 0},
		{"go1.26.10", "go1.26.9", 1},
		{"go1.9", "go1.10", -1},
		{"go1.26", "go1.26.0", -1},
		{"go1.27rc1", "go1.27.0", -1},
		{"go1.27rc1", "go1.27rc2", -1},
		{"go1.27", "go1.27rc1", -1},
		{"devel +abc", "devel +def", 0},
	}
	for _, tc := range cases {
		got := CompareGoVersions(tc.a, tc.b)
		if (got < 0) != (tc.want < 0) || (got > 0) != (tc.want > 0) {
			t.Fatalf("CompareGoVersions(%q, %q) = %d, want sign %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestResolveGoVersionRunsSanitisedInTheModule holds the invariant that keeps
// vulnerability evidence independent of the invocation directory: the version
// that decides which standard library is judged is read from the module, under
// the same sanitised environment as every other check, and never from wherever
// the operator stood.
func TestResolveGoVersionRunsSanitisedInTheModule(t *testing.T) {
	t.Parallel()
	runner := &stubRunner{result: Result{Stdout: "go1.26.6\n"}}
	got, err := ResolveGoVersion(t.Context(), runner, "/modules/backend")
	if err != nil {
		t.Fatalf("ResolveGoVersion: %v", err)
	}
	if got != "go1.26.6" {
		t.Fatalf("resolved version = %q", got)
	}
	if runner.last.Dir != "/modules/backend" {
		t.Fatalf("the probe ran in %q, not in the module", runner.last.Dir)
	}
	if !slices.Equal(runner.last.Args, []string{"env", "GOVERSION"}) {
		t.Fatalf("probe args = %v", runner.last.Args)
	}
}

func TestResolveGoVersionReportsAFailingProbe(t *testing.T) {
	t.Parallel()
	runner := &stubRunner{result: Result{ExitCode: 1, Stderr: "go: cannot find main module"}}
	if _, err := ResolveGoVersion(t.Context(), runner, "/nowhere"); err == nil {
		t.Fatal("a failing go env probe reported a version")
	}
}
