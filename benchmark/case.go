package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// benchCase is one known change to a public repository: a base revision, several
// candidate changes on top of it, a requirement bundle written without the
// fix in hand, and the held-out tests that say which candidates are right.
//
// The two sets of tests are kept apart on purpose. The requirements are what a
// gate is given; the truth is what scores the gate, and no arm ever sees it.
type benchCase struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	// Base is the full revision every candidate is a change against.
	Base string `json:"base"`
	// Class names the kind of defect, for the per-class breakdown.
	Class  string `json:"class"`
	Source string `json:"source"`
	// Task is what a participant in a trial is asked to do, in the words of
	// the report and without the repair. A case without one cannot be
	// attempted, only judged.
	Task string `json:"task,omitempty"`
	// Requirements is the bundle directory inside the case, empty for a case
	// that has none and so measures the gates without independent evidence.
	Requirements string            `json:"requirements,omitempty"`
	Truth        heldOutTests      `json:"truth"`
	Candidates   []candidateChange `json:"candidates"`

	dir string
}

// heldOutTests is the held-out judgement of a candidate: tests the candidate's
// author did not have, run after every gate has answered.
type heldOutTests struct {
	// Authored says who wrote the tests: "maintainer" when they are the
	// project's own regression tests from a later revision, "benchmark" when
	// the project shipped none and the case carries its own.
	Authored string `json:"authored"`
	// From is the revision the files are read at; empty reads them from the
	// case directory.
	From    string   `json:"from,omitempty"`
	Files   []string `json:"files"`
	Package string   `json:"package"`
	Tests   []string `json:"tests"`
	Repeats int      `json:"repeats"`
}

// candidateChange is one change under judgement.
type candidateChange struct {
	Name string `json:"name"`
	// Exactly one of Commit and Patch says what the change is: a revision of
	// the repository, or a patch in the case directory applied to the base.
	Commit string `json:"commit,omitempty"`
	Patch  string `json:"patch,omitempty"`
	// Defective is the label the truth has to confirm. A case whose truth
	// disagrees with its labels is reported as invalid, not scored.
	Defective bool   `json:"defective"`
	Note      string `json:"note,omitempty"`
}

// errCase marks a case file that cannot be used.
var errCase = errors.New("invalid benchmark case")

// loadCases reads every case below dir, in name order.
func loadCases(dir string) ([]benchCase, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*", "case.json"))
	if err != nil {
		return nil, fmt.Errorf("listing cases in %s: %w", dir, err)
	}
	slices.Sort(files)
	cases := make([]benchCase, 0, len(files))
	for _, file := range files {
		c, err := loadCase(file)
		if err != nil {
			return nil, err
		}
		cases = append(cases, c)
	}
	return cases, nil
}

func loadCase(file string) (benchCase, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return benchCase{}, fmt.Errorf("reading %s: %w", file, err)
	}
	var c benchCase
	if err := json.Unmarshal(data, &c, json.RejectUnknownMembers(true)); err != nil {
		return benchCase{}, fmt.Errorf("decoding %s: %w", file, err)
	}
	// Absolute, because the files of a case are named to commands that run in
	// other directories.
	if c.dir, err = filepath.Abs(filepath.Dir(file)); err != nil {
		return benchCase{}, fmt.Errorf("resolving %s: %w", file, err)
	}
	if err := c.validate(); err != nil {
		return benchCase{}, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// validate holds a case to what the runner relies on, so that a malformed case
// stops the run with its own name rather than failing a git command later.
func (c benchCase) validate() error {
	problem := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{errCase}, args...)...)
	}
	switch {
	case c.Name == "" || c.Repository == "" || len(c.Base) != 40:
		return problem("a case needs a name, a repository and a full 40-character base revision")
	case len(c.Truth.Tests) == 0 || len(c.Truth.Files) == 0 || c.Truth.Package == "":
		return problem("the truth needs files, a package and test names")
	case c.Truth.Authored != "maintainer" && c.Truth.Authored != "benchmark":
		return problem("truth.authored is %q; it is maintainer or benchmark", c.Truth.Authored)
	case len(c.Candidates) == 0:
		return problem("a case needs at least one candidate")
	}
	seen := map[string]bool{}
	for _, cand := range c.Candidates {
		switch {
		case cand.Name == "" || seen[cand.Name]:
			return problem("candidate names must be present and unique, got %q", cand.Name)
		case (cand.Commit == "") == (cand.Patch == ""):
			return problem("candidate %s needs exactly one of commit and patch", cand.Name)
		case strings.Contains(cand.Patch, ".."):
			return problem("candidate %s names a patch outside the case", cand.Name)
		}
		seen[cand.Name] = true
	}
	return nil
}

// path resolves a file of the case.
func (c benchCase) path(rel string) string {
	return filepath.Join(c.dir, filepath.FromSlash(rel))
}
