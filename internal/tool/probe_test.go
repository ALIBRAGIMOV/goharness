package tool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const unreadableExportData = `{"Issues":[{"FromLinter":"typecheck","Text":"could not import strconv ` +
	`(-: could not load export data: internal error in importing \"strconv\" (cannot decode ` +
	`\"strconv\", export data version 6 is greater than maximum supported version 5))",` +
	`"Pos":{"Filename":"probe.go","Line":4,"Column":8}}]}`

// TestProbeTellsAnUnreadableToolchainFromAHealthyOne holds the one question
// the probe exists to answer, in both directions.
func TestProbeTellsAnUnreadableToolchainFromAHealthyOne(t *testing.T) {
	t.Parallel()
	linter := Golangci{Path: "golangci-lint", Version: GolangciLintPin}

	unreadable := &stubRunner{result: Result{ExitCode: 1, Stdout: unreadableExportData}}
	if err := ProbeGolangci(t.Context(), unreadable, linter); !errors.Is(err, ErrExportData) {
		t.Errorf("ProbeGolangci over unreadable export data = %v, want ErrExportData", err)
	}

	healthy := &stubRunner{result: Result{Stdout: `{"Issues":[]}`}}
	if err := ProbeGolangci(t.Context(), healthy, linter); err != nil {
		t.Errorf("ProbeGolangci over a module the linter loads = %v, want nil", err)
	}
	// The probe module lives outside any repository and is removed afterwards.
	dir := healthy.last.Dir
	if dir == "" || strings.HasPrefix(dir, mustGetwd(t)) {
		t.Errorf("ProbeGolangci linted %q, want a directory outside the working tree", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ProbeGolangci left its module behind at %s (stat: %v)", dir, err)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolving the working directory: %v", err)
	}
	return dir
}

func TestGolangciBuildReleaseIsRead(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"golangci-lint has version 2.16.0 built with go1.27.4 from 4142a21e on 2026-12-09T12:11:09Z": "go1.27.4",
		"golangci-lint has version 2.16.0 built with go1.27.4\n":                                     "go1.27.4",
		"golangci-lint has version 2.16.0":                                                           "",
	} {
		if got := parseGolangciBuiltWith(in); got != want {
			t.Errorf("parseGolangciBuiltWith(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveVersionReadsWhatTheBinarySaysOfItself(t *testing.T) {
	t.Parallel()
	const line = "golangci-lint has version 2.16.0 built with go1.27.4 from 4142a21e on 2026-12-09T12:11:09Z\n"
	got, err := Golangci{Path: "golangci-lint"}.ResolveVersion(t.Context(), &stubRunner{result: Result{Stdout: line}})
	if err != nil {
		t.Fatalf("ResolveVersion: %v", err)
	}
	if got.Version != "2.16.0" || got.BuiltWith != "go1.27.4" {
		t.Errorf("ResolveVersion = version %q built with %q, want 2.16.0 built with go1.27.4", got.Version, got.BuiltWith)
	}

	for name, runner := range map[string]*stubRunner{
		"the binary cannot be started":    {err: errors.New("exec format error")},
		"the binary exits with a failure": {result: Result{ExitCode: 2, Stderr: "unknown flag"}},
		"the binary prints no version":    {result: Result{Stdout: "golangci-lint\n"}},
	} {
		if resolved, err := (Golangci{Path: "golangci-lint"}).ResolveVersion(t.Context(), runner); err == nil {
			t.Errorf("ResolveVersion when %s = version %q and no error, want an error", name, resolved.Version)
		}
	}
}
