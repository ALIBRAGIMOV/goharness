package toolcache_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/toolcache"
)

func TestRunRecordsAreListedOldestDayFirst(t *testing.T) {
	t.Parallel()
	cache := toolcache.OpenAt(filepath.Join(t.TempDir(), "cache"))

	if files, err := cache.RunFiles(); err != nil || len(files) != 0 {
		t.Fatalf("RunFiles on a cache that recorded nothing = %v, %v, want none and no error", files, err)
	}

	for _, run := range []struct{ day, name string }{
		{"2026-12-11", "100000.000-verify-ADMITTED"},
		{"2026-12-10", "235959.000-verify-REJECTED"},
		{"2026-12-11", "090000.000-audit-REJECTED"},
	} {
		if err := cache.WriteRun(run.day, run.name, map[string]string{"schema": "test"}); err != nil {
			t.Fatalf("WriteRun(%s, %s): %v", run.day, run.name, err)
		}
	}
	stray := filepath.Join(cache.RunsDir(), "2026-12-11", "notes.txt")
	if err := os.WriteFile(stray, []byte("not a record"), 0o600); err != nil {
		t.Fatalf("writing a stray file: %v", err)
	}

	files, err := cache.RunFiles()
	if err != nil {
		t.Fatalf("RunFiles: %v", err)
	}
	var got []string
	for _, path := range files {
		rel, relErr := filepath.Rel(cache.RunsDir(), path)
		if relErr != nil {
			t.Fatalf("RunFiles listed %s, outside %s", path, cache.RunsDir())
		}
		got = append(got, filepath.ToSlash(rel))
	}
	want := []string{
		"2026-12-10/235959.000-verify-REJECTED.json",
		"2026-12-11/090000.000-audit-REJECTED.json",
		"2026-12-11/100000.000-verify-ADMITTED.json",
	}
	if !slices.Equal(got, want) {
		t.Errorf("RunFiles = %v, want %v: records only, oldest day first", got, want)
	}

	removed, err := cache.ClearRuns()
	if err != nil || removed != 3 {
		t.Fatalf("ClearRuns = %d, %v, want 3 records removed", removed, err)
	}
	if files, err := cache.RunFiles(); err != nil || len(files) != 0 {
		t.Errorf("RunFiles after ClearRuns = %v, %v, want none", files, err)
	}
}

// TestRunRecordsThatCannotBeListedAreAnError keeps a count honest: a runs
// directory that cannot be walked must not read as a cache with no runs.
func TestRunRecordsThatCannotBeListedAreAnError(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatalf("creating the cache root: %v", err)
	}
	// A file where the directory should be: the walk reaches it and cannot
	// descend, which is not the same as there being nothing to walk.
	if err := os.WriteFile(filepath.Join(root, "runs"), []byte("in the way"), 0o600); err != nil {
		t.Fatalf("blocking the runs directory: %v", err)
	}
	cache := toolcache.OpenAt(root)
	if err := cache.WriteRun("2026-12-11", "100000.000-verify-ADMITTED", map[string]string{}); err == nil {
		t.Error("WriteRun under a path that is not a directory = nil error, want the failure reported")
	}
}
