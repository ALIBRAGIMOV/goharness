package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/cli"
	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/toolcache"
)

// TestAVerificationRunLeavesOneRecord holds both halves of the run record: a
// finished run files exactly one, and a run told to trust no cache files none.
func TestAVerificationRunLeavesOneRecord(t *testing.T) {
	useGolangci(t)
	root := filepath.Join(t.TempDir(), "cache")
	t.Setenv(toolcache.EnvCacheRoot, root)
	dir := newFixtureRepo(t)
	cache := toolcache.OpenAt(root)

	if code, out, errOut := invoke(t, "verify", "--quiet", "--no-cache", "--dir", dir); code != cli.ExitAdmitted {
		t.Fatalf("verify --no-cache exit = %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if files, err := cache.RunFiles(); err != nil || len(files) != 0 {
		t.Fatalf("verify --no-cache left %d record(s) (%v), want none", len(files), err)
	}

	if code, out, errOut := invoke(t, "verify", "--quiet", "--dir", dir); code != cli.ExitAdmitted {
		t.Fatalf("verify exit = %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	files, err := cache.RunFiles()
	if err != nil || len(files) != 1 {
		t.Fatalf("verify left %d record(s) (%v), want one", len(files), err)
	}

	code, out, errOut := invoke(t, "stats", "--days", "0")
	if code != cli.ExitAdmitted {
		t.Fatalf("stats exit = %d\nstderr:\n%s", code, errOut)
	}
	for _, want := range []string{"1 run(s)", "ADMITTED 1", "1 task(s)", "of which 1 on the first run (100%)"} {
		if !strings.Contains(out, want) {
			t.Errorf("stats output does not say %q:\n%s", want, out)
		}
	}
}

func TestStatsCountsOnlyWhatItIsAskedFor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	t.Setenv(toolcache.EnvCacheRoot, root)
	cache := toolcache.OpenAt(root)
	now := time.Now().UTC()
	for _, record := range []report.RunRecord{
		{At: now.Add(-time.Hour), Module: "example.com/app", Mode: "verify", Verdict: "REJECTED", Base: "aaa"},
		{At: now, Module: "example.com/app", Mode: "verify", Verdict: "ADMITTED", Base: "aaa"},
		{At: now, Module: "example.com/other", Mode: "verify", Verdict: "ADMITTED", Base: "bbb"},
		{At: now.AddDate(0, 0, -90), Module: "example.com/app", Mode: "audit", Verdict: "REJECTED"},
	} {
		record.Schema = report.RunSchemaID
		if err := cache.WriteRun(record.RunDay(), record.RunName()+"-"+record.Module[len("example.com/"):], record); err != nil {
			t.Fatalf("WriteRun: %v", err)
		}
	}

	code, out, errOut := invoke(t, "stats", "--module", "example.com/app")
	if code != cli.ExitAdmitted {
		t.Fatalf("stats exit = %d\nstderr:\n%s", code, errOut)
	}
	for _, want := range []string{"2 run(s)", "1 task(s)", "of which 0 on the first run (0%)", "median runs to admit: 2.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("stats --module output does not say %q:\n%s", want, out)
		}
	}

	if code, out, _ := invoke(t, "stats", "--days", "0"); code != cli.ExitAdmitted || !strings.Contains(out, "4 run(s)") {
		t.Errorf("stats --days 0 exit = %d, want every record counted:\n%s", code, out)
	}
	if code, out, _ := invoke(t, "stats", "--clear"); code != cli.ExitAdmitted || !strings.Contains(out, "deleted 4 run record(s)") {
		t.Errorf("stats --clear exit = %d, output:\n%s", code, out)
	}
	if code, out, _ := invoke(t, "stats", "--days", "0"); code != cli.ExitAdmitted || !strings.Contains(out, "no runs recorded") {
		t.Errorf("stats after --clear exit = %d, want no records left:\n%s", code, out)
	}
}

func TestStatsRefusesAFileThatIsNotARunRecord(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	t.Setenv(toolcache.EnvCacheRoot, root)
	if err := toolcache.OpenAt(root).WriteRun("2026-01-01", "stray", map[string]string{"schema": "something/else"}); err != nil {
		t.Fatalf("WriteRun: %v", err)
	}
	code, _, errOut := invoke(t, "stats", "--days", "0")
	if code != cli.ExitInconclusive || !strings.Contains(errOut, "something/else") {
		t.Fatalf("stats over a foreign file exit = %d, stderr %q, want exit %d naming the schema",
			code, errOut, cli.ExitInconclusive)
	}
}
