package toolcache

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// runsDirName holds one small record per finished verification run.
//
// It is the second thing a verification command writes, after derived base
// evidence, and it differs from that in the way that matters: nothing a verdict
// depends on ever reads it. It exists so that a person can ask how the gate
// has been going, and deleting it changes no answer the gate gives.
const runsDirName = "runs"

// RunsDir is the directory holding the run records, whether or not it exists.
func (c *Cache) RunsDir() string { return filepath.Join(c.root, runsDirName) }

// WriteRun stores one run record under a day directory. The name is the
// caller's and must be unique within the day; the write is temp-file-then-
// rename, so a reader never observes half a record.
func (c *Cache) WriteRun(day, name string, record any) error {
	return writeJSON(filepath.Join(c.RunsDir(), day, name+".json"), record)
}

// RunFiles lists every stored run record, oldest day first and in name order
// within a day. A cache that has recorded nothing lists nothing.
func (c *Cache) RunFiles() ([]string, error) {
	var out []string
	err := filepath.WalkDir(c.RunsDir(), func(path string, entry fs.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil && errors.Is(walkErr, fs.ErrNotExist):
			return nil
		case walkErr != nil:
			return walkErr
		case entry.IsDir() || filepath.Ext(path) != ".json":
			return nil
		}
		out = append(out, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing the run records: %w", err)
	}
	slices.Sort(out)
	return out, nil
}

// ClearRuns deletes every run record and reports how many there were.
func (c *Cache) ClearRuns() (int, error) {
	files, err := c.RunFiles()
	if err != nil {
		return 0, err
	}
	if err := os.RemoveAll(c.RunsDir()); err != nil {
		return 0, fmt.Errorf("deleting the run records: %w", err)
	}
	return len(files), nil
}
