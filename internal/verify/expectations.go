package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// What became, in the change, of a test whose expectation it overturned.
const (
	// FateRewritten means the change holds a test of that name with other code.
	FateRewritten = "rewritten"
	// FateDeleted means the change holds no test of that name.
	FateDeleted = "deleted"
	// FateUnchanged means the test's own code is as it was, so what the change
	// moved is something the test reads: a fixture, or a helper beside it.
	FateUnchanged = "unchanged"
)

// ExpectationsReport is what the base revision's own tests said about the
// change's code.
//
// A change that edits a test, or a file a test reads, is judged by its own
// tests as it left them. This is the other half: the tests the base revision
// had, with the fixtures it had, compiled against the code the change wrote.
// Where they agree with the base revision nothing the suite pinned has moved,
// whatever was done to the test files. Where one of them passed there and
// fails here, an expectation was overturned, and the report says which and
// what the change did to the test.
type ExpectationsReport struct {
	Suites     []SuiteReplay    `json:"suites"`
	Overturned []OverturnedTest `json:"overturned"`
}

// SuiteReplay is one package's base-revision tests run against the change.
//
// The counts are of top-level tests and add up: every test that ran against
// the change either held, was overturned, is broken in the change's own suite
// too, failed at the base revision as well, answered unsteadily, or was past
// the number this run confirms.
type SuiteReplay struct {
	Package string `json:"package"`
	// Replayed counts the tests of the base revision that ran against the
	// change's code and passed or failed there.
	Replayed   int `json:"replayed"`
	Held       int `json:"held"`
	Overturned int `json:"overturned"`
	// Skipped counts the tests that ran nothing against the change's code:
	// they skipped themselves, or every one of their subtests did. A test
	// that needs a service, or a tool the checkout does not track, does this
	// in the replay tree, and what it pins was not looked at.
	Skipped int `json:"skipped"`
	// Broken counts the tests that fail against the change and that the
	// change's own suite fails as well. They are test failures and are
	// reported as that.
	Broken int `json:"broken"`
	// FailingAtBase counts the tests that fail at the base revision too, so
	// they pinned nothing.
	FailingAtBase int `json:"failingAtBase"`
	// Unsteady counts the tests that did not give one answer every run on one
	// of the two builds.
	Unsteady int `json:"unsteady"`
	// Unconfirmed counts the failing tests past the number a run takes to
	// both builds again; nothing is said of them beyond that they failed once.
	Unconfirmed int `json:"unconfirmed"`
	// NotCompiling names the tests left out because they no longer compile
	// against the change. Nothing is known of what they would have observed.
	NotCompiling []string `json:"notCompiling"`
	// Whole says every test of the base revision's suite was replayed. When
	// it is false only the tests that could answer differently were: the ones
	// whose own code the change rewrote or removed, and the ones that use a
	// declaration of the test files it rewrote or removed. The rest are the
	// same tests in the change's own suite, which ran them.
	Whole bool `json:"wholeSuite"`
	// Problem says why the suite was not replayed, or not to its end.
	Problem string `json:"problem,omitzero"`
}

// OverturnedTest is one test that passed at the base revision and fails when
// the same test, with the same fixtures, meets the change's code.
type OverturnedTest struct {
	Package string `json:"package"`
	Test    string `json:"test"`
	// File is where the test is in the change, or where it was at the base
	// revision when the change deleted it.
	File string `json:"file"`
	Fate string `json:"fate"`
	// Class and Observed are the failure as the base revision's test reported
	// it against the change's code.
	Class    string   `json:"class"`
	Observed []string `json:"observed"`

	line int
}

const (
	// suiteLimit bounds one run of one package's suite in a run that has no
	// deadline of its own.
	suiteLimit = 10 * time.Minute
	// confirmRuns is how many times a failing test is run again on each
	// build. An expectation counts as overturned only when the test passed
	// every one of them at the base revision and failed every one against the
	// change.
	confirmRuns = 3
	// maxConfirmed bounds how many failing tests of one package are taken to
	// both builds again. A change that fails more than this many has been
	// described by the first of them.
	maxConfirmed = 24
)

// runBaseSuite replays the base revision's tests against the change's code,
// in every package whose tests or fixtures the change touched.
func (c *comparison) runBaseSuite(ctx context.Context) (_ checkResult, err error) {
	report := &ExpectationsReport{Suites: []SuiteReplay{}, Overturned: []OverturnedTest{}}
	result := checkResult{expectations: report}
	dirs := c.replayDirs()
	if len(dirs) == 0 {
		return result, nil
	}
	scratch, err := os.MkdirTemp("", "goharness-suite-")
	if err != nil {
		return checkResult{}, fmt.Errorf("creating the suite scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()
	session := &evaluate.Session{
		Runner: c.engine.Runner, Logger: c.engine.Logger, Scratch: scratch,
		GoVersion: cmp.Or(c.engine.GoVersion, tool.GoVersion()),
	}
	tree := &replayTree{c: c}
	defer func() { err = errors.Join(err, tree.remove(ctx)) }()
	for i, dir := range slices.Sorted(maps.Keys(dirs)) {
		replay, overturned, err := c.replay(ctx, session, tree, replayOf{dir: dir, reads: dirs[dir], index: i})
		if err != nil {
			return checkResult{}, err
		}
		if replay == nil {
			continue
		}
		report.Suites = append(report.Suites, *replay)
		for _, o := range overturned {
			report.Overturned = append(report.Overturned, o)
			result.evidence = append(result.evidence, c.overturnedEvidence(o))
		}
	}
	return result, nil
}

// replayDirs returns the package directories whose base-revision suite could
// say something the change's own suite does not. The value says the change
// moved a fixture the package's tests read, which leaves no way to tell which
// tests it reaches.
//
// A directory is one where the change touched a test file in any way. Adding
// one counts: a file that brings a TestMain or an init changes what every
// test of the package starts from, and the base revision's suite, which does
// not have it, is then the only one that meets the code as it is. The
// directory is the one the base revision held the file in, so a directory of
// tests the change deleted or moved away is still replayed.
func (c *comparison) replayDirs() map[string]bool {
	dirs := map[string]bool{}
	reads := func(key string) {
		for _, pkg := range c.head.inputs.Fixtures[key] {
			dir, _, ok := c.head.graph.DirAndName(pkg)
			if !ok {
				continue
			}
			if rel, err := filepath.Rel(c.head.root, dir); err == nil {
				dirs[filepath.ToSlash(rel)] = true
			}
		}
	}
	for _, e := range c.engine.ChangedEntries {
		for _, side := range []change.Entry{
			{Path: e.Path, Status: e.Status},
			{Path: e.OldPath, Status: change.StatusDeleted},
		} {
			switch {
			case side.Path == "":
			case c.fixture(side.Path):
				// A fixture the change added is one the base revision's tests
				// never read.
				if side.Status != change.StatusAdded {
					reads(side.Path)
				}
			case strings.HasSuffix(side.Path, "_test.go"):
				if _, marked := dirs[path.Dir(side.Path)]; !marked {
					dirs[path.Dir(side.Path)] = false
				}
			}
		}
	}
	for _, repoPath := range c.outside {
		reads(filepath.Join(c.engine.GitRoot, filepath.FromSlash(repoPath)))
	}
	return dirs
}

// fixture reports a changed file that is part of what the tests expect and no
// part of what the change is built from or runs on. The key is the file's
// path in the module, or its absolute path where it lies outside the module.
func (c *comparison) fixture(key string) bool {
	_, ok := c.head.inputs.Fixtures[key]
	return ok
}

// replayOf names one package whose base-revision suite is replayed.
type replayOf struct {
	dir string
	// reads says the change moved a fixture the package's tests read, so
	// every test is replayed.
	reads bool
	index int
}

// replayTree is the base revision checked out a second time with the change's
// code copied into it: the tree the base revision's suite is replayed in.
//
// It holds the base revision's tests and fixtures and the change's everything
// else. A real tree is what makes the replay mean what it says. The code the
// tests reach is the change's whether it is compiled in, embedded, read from
// disk while a test runs, or built by a test that starts the go command
// itself; and the tests, their fixtures, their working directory and the
// paths their files were compiled under are the base revision's. Built beside
// the base revision's own worktree, the two binaries of a comparison then
// differ in the code and in nothing a test can see of where it is.
//
// It is made on first use and is the gate's own to write: nothing here
// touches the working tree or the worktree the base revision is judged in.
type replayTree struct {
	c    *comparison
	wt   *repo.BaseWorktree
	root string
	fsys *os.Root
}

// open returns the module root of the replay tree, making the tree first if
// this is the first suite to need it.
func (r *replayTree) open(ctx context.Context) (string, fs.FS, error) {
	if r.fsys != nil {
		return r.root, r.fsys.FS(), nil
	}
	c := r.c
	prefix, err := filepath.Rel(c.engine.GitRoot, c.head.root)
	if err != nil || c.engine.GitRoot == "" {
		return "", nil, fmt.Errorf("placing the module below the repository root %q: %w", c.engine.GitRoot, err)
	}
	wt, err := repo.AddBaseWorktree(ctx, c.engine.Git, c.head.root, c.engine.Revisions.Base)
	if err != nil {
		return "", nil, err
	}
	r.wt = wt
	tree, err := os.OpenRoot(wt.Dir)
	if err != nil {
		return "", nil, fmt.Errorf("opening the replay tree: %w", err)
	}
	defer func() { err = errors.Join(err, tree.Close()) }()
	// The replay tree is laid out as the repository is, so one path below
	// the root names a file in both.
	from, err := os.OpenRoot(c.engine.GitRoot)
	if err != nil {
		return "", nil, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { err = errors.Join(err, from.Close()) }()
	// Everything the change took away goes first, and what it wrote is
	// written after. On a file system that folds case, a file renamed to its
	// own name in another case is one file under both names: written first
	// and then removed, it would be gone.
	var gone, written []change.Entry
	for _, e := range c.engine.ChangedEntries {
		if e.OldPath != "" {
			gone = append(gone, change.Entry{Path: e.OldPath, Status: change.StatusDeleted})
		}
		if e.Status == change.StatusDeleted {
			gone = append(gone, change.Entry{Path: e.Path, Status: e.Status})
			continue
		}
		written = append(written, change.Entry{Path: e.Path, Status: e.Status})
	}
	for _, side := range slices.Concat(gone, written) {
		if c.fixture(side.Path) {
			continue
		}
		if err := lay(from, tree, filepath.Join(prefix, filepath.FromSlash(side.Path)), side.Status); err != nil {
			return "", nil, err
		}
	}
	// A file of a neighbouring module is part of this one's build only where
	// this one is built from that module's directory, and copying it into a
	// tree that is not is harmless.
	for _, repoPath := range c.outside {
		at := filepath.FromSlash(repoPath)
		if c.fixture(filepath.Join(c.engine.GitRoot, at)) {
			continue
		}
		status := change.StatusModified
		if _, statErr := from.Lstat(at); statErr != nil {
			status = change.StatusDeleted
		}
		if err := lay(from, tree, at, status); err != nil {
			return "", nil, err
		}
	}
	r.root = filepath.Join(wt.Dir, prefix)
	if r.fsys, err = os.OpenRoot(r.root); err != nil {
		return "", nil, fmt.Errorf("opening the module in the replay tree: %w", err)
	}
	return r.root, r.fsys.FS(), nil
}

// lay makes one changed path of the replay tree what the change made of it: a
// copy of its file, the same link, or nothing. A test file is not touched:
// those stay the base revision's, as the fixtures the caller leaves out do.
//
// What the base revision had at the path is taken away before anything is
// written there. Written over, a link would pass the bytes on to the file it
// names, a link out of the tree would refuse them, and so would a directory
// the change replaced by a file. Only what is empty is taken away: a
// directory that still holds the base revision's tests is an error, since the
// tree cannot be both revisions there.
func lay(from, tree *os.Root, at string, status change.Status) error {
	if strings.HasSuffix(at, "_test.go") {
		return nil
	}
	var info fs.FileInfo
	if status != change.StatusDeleted {
		var err error
		info, err = from.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.IsDir() {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", at, err)
		}
	}
	if err := tree.Remove(at); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing %s from the replay tree: %w", at, err)
	}
	if info == nil {
		return nil
	}
	if parent := filepath.Dir(at); parent != "." {
		if err := tree.MkdirAll(parent, 0o750); err != nil {
			return fmt.Errorf("creating %s in the replay tree: %w", parent, err)
		}
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := from.Readlink(at)
		if err != nil {
			return fmt.Errorf("reading the link %s: %w", at, err)
		}
		if err := tree.Symlink(target, at); err != nil {
			return fmt.Errorf("linking %s in the replay tree: %w", at, err)
		}
		return nil
	}
	content, err := from.ReadFile(at)
	if err != nil {
		return fmt.Errorf("reading %s: %w", at, err)
	}
	if err := tree.WriteFile(at, content, info.Mode().Perm()); err != nil {
		return fmt.Errorf("writing %s in the replay tree: %w", at, err)
	}
	return nil
}

// remove takes the replay tree away, if one was made.
func (r *replayTree) remove(ctx context.Context) error {
	var closeErr error
	if r.fsys != nil {
		closeErr = r.fsys.Close()
	}
	if r.wt == nil {
		return closeErr
	}
	return errors.Join(closeErr, r.wt.Remove(ctx))
}

// scrub takes the replay tree's own path out of what a test printed. The
// path is made up for the run, and a report that carried it would differ from
// the next run's.
func (r *replayTree) scrub(lines []string) []string {
	if r.wt == nil {
		return lines
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		for _, root := range []string{r.root, r.wt.Dir} {
			line = strings.ReplaceAll(line, root+string(filepath.Separator), "")
			line = strings.ReplaceAll(line, root, ".")
		}
		out = append(out, line)
	}
	return out
}

// replay runs one package's base-revision suite against the change and sorts
// the tests that fail there by why. It returns nil for a package the base
// revision has no tests in, and for one none of whose tests can answer
// differently from the change's own copy of them.
func (c *comparison) replay(
	ctx context.Context, session *evaluate.Session, tree *replayTree, of replayOf,
) (*SuiteReplay, []OverturnedTest, error) {
	dir := of.dir
	atBase := evaluate.Suite{Dir: dir, Root: c.base.root, Files: c.base.tree.FS()}
	if !hasTests(atBase) {
		return nil, nil, nil
	}
	pkg := path.Join(c.head.modulePath, dir)
	out := &SuiteReplay{Package: pkg, NotCompiling: []string{}}
	if hasCode(c.base.tree.FS(), dir) && !hasCode(c.head.tree.FS(), dir) {
		out.Problem = "the change removed or moved this package's code, so the base revision's tests " +
			"have nothing here to run against"
		return out, nil, nil
	}
	diff, err := analyze.DiffSuites(ctx, c.base.tree.FS(), c.head.tree.FS(), dir)
	if err != nil {
		return nil, nil, err
	}
	out.Whole = of.reads || diff.Whole
	if !out.Whole && len(diff.Moved) == 0 {
		// Every test the base revision had is in the change's suite as it was.
		return nil, nil, nil
	}
	var names []string
	if !out.Whole {
		names = diff.Moved
	}
	root, files, err := tree.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	inTree := evaluate.Suite{Dir: dir, Root: root, Files: files}
	against, err := session.BuildSuite(ctx, inTree, fmt.Sprintf("change-%d", of.index))
	if err != nil {
		return nil, nil, err
	}
	if against.Problem != "" {
		out.Problem = "the base revision's tests do not build against the change: " +
			strings.Join(tree.scrub([]string{compilerLine(against.Problem)}), "")
		return out, nil, nil
	}
	out.NotCompiling = nonNilStrings(against.Dropped)
	// The run's deadline is the suite's limit, as it is every other check's.
	// A limit of the suite's own is for a run that has no deadline, where a
	// base test the change made hang would otherwise never end.
	limit := suiteLimit
	if _, bounded := ctx.Deadline(); bounded {
		limit = 0
	}
	run, err := session.RunSuite(ctx, against, inTree, names, limit)
	if err != nil {
		return nil, nil, err
	}
	if run.Stopped {
		// How far a stopped suite had got is a fact about the machine, and a
		// count of it would differ from the next run's.
		out.Problem = run.Reason
		return out, nil, nil
	}
	out.Replayed, out.Held, out.Skipped = len(run.Passed)+len(run.Failed), len(run.Passed), len(run.Skipped)
	if run.Incomplete {
		out.Problem = run.Reason
	}
	if len(run.Failed) == 0 {
		return out, nil, nil
	}
	overturned, err := c.classify(ctx, session, tree, out, replayFailures{
		index: of.index, atBase: atBase, inTree: inTree, against: against, diff: diff,
		tests: slices.Sorted(slices.Values(run.Failed)),
	})
	return out, overturned, err
}

// replayFailures is what one replay leaves to be explained: the base
// revision's tests that failed against the change, and the two trees and the
// build they are run again in.
type replayFailures struct {
	index          int
	atBase, inTree evaluate.Suite
	against        evaluate.BuiltSuite
	diff           analyze.SuiteDiff
	tests          []string
}

// classify runs each failing test again on both sides and counts it by why
// it failed. A test is an overturned expectation only where it passed every run
// in the base revision's own tree, failed every run against the change, and
// the change's own suite does not fail it.
func (c *comparison) classify(
	ctx context.Context, session *evaluate.Session, tree *replayTree, out *SuiteReplay, f replayFailures,
) ([]OverturnedTest, error) {
	own, err := session.BuildSuite(ctx, f.atBase, fmt.Sprintf("base-%d", f.index))
	if err != nil {
		return nil, err
	}
	if own.Problem != "" {
		// A suite that does not build where it was written pinned nothing.
		out.FailingAtBase = len(f.tests)
		return nil, nil
	}
	var overturned []OverturnedTest
	for i, name := range f.tests {
		if i >= maxConfirmed {
			out.Unconfirmed = len(f.tests) - maxConfirmed
			break
		}
		before, err := session.Repeat(ctx, own, f.atBase, name, confirmRuns, evaluate.DefaultTimeout)
		if err != nil {
			return nil, err
		}
		after, err := session.Repeat(ctx, f.against, f.inTree, name, confirmRuns, evaluate.DefaultTimeout)
		if err != nil {
			return nil, err
		}
		switch {
		case before.State == evaluate.Failed:
			out.FailingAtBase++
		case before.State != evaluate.Passed || after.State != evaluate.Failed:
			out.Unsteady++
		case c.failsAtHead(out.Package, name):
			out.Broken++
		default:
			out.Overturned++
			did, at := fateOf(f.diff, name)
			overturned = append(overturned, OverturnedTest{
				Package: out.Package, Test: name, File: at.File, Fate: did, line: at.Line,
				Class: string(after.Class), Observed: nonNilStrings(tree.scrub(after.Observed)),
			})
		}
	}
	return overturned, nil
}

// hasCode reports whether a package directory holds a Go file that is not a
// test.
func hasCode(tree fs.FS, dir string) bool {
	entries, err := fs.ReadDir(tree, dir)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool {
		name := entry.Name()
		return !entry.IsDir() && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
	})
}

// failsAtHead reports whether the change's own suite failed a test, or failed
// to build the package's tests at all, which fails every one of them.
func (c *comparison) failsAtHead(pkg, name string) bool {
	return c.failing[policy.RuleTestFailure+" "+pkg+" "+name] || c.failing[policy.RuleTestFailure+" "+pkg+" "]
}

// hasTests reports whether a suite's directory holds a test file.
func hasTests(suite evaluate.Suite) bool {
	entries, err := fs.ReadDir(suite.Files, suite.Dir)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool {
		return !entry.IsDir() && strings.HasSuffix(entry.Name(), "_test.go")
	})
}

// fateOf says what the change did to one test of the base revision, and where
// to point a reader: at the test in the change, or at where the base revision
// had it when the change holds none of that name.
func fateOf(diff analyze.SuiteDiff, name string) (string, analyze.TestDecl) {
	was := diff.Earlier[name]
	now, kept := diff.Later[name]
	switch {
	case !kept:
		return FateDeleted, was
	case now.Digest == was.Digest:
		return FateUnchanged, now
	default:
		return FateRewritten, now
	}
}

// overturnedEvidence is the finding an overturned expectation is reported as.
// Its identity is the test: what the test printed moves with the code, and the
// test whose expectation moved does not.
func (c *comparison) overturnedEvidence(o OverturnedTest) evidence.Evidence {
	seen := "it reported nothing"
	if len(o.Observed) > 0 {
		seen = o.Observed[0]
	}
	did := map[string]string{
		FateRewritten: "the change rewrote the test",
		FateDeleted:   "the change deleted the test",
		FateUnchanged: "the change left the test as it was and moved something it reads, a fixture or a helper",
	}[o.Fate]
	e := c.head.newEvidence(policy.RuleExpectationMoved, "go test -overlay", tool.GoVersion(),
		evidence.SeverityWarning, o.File, o.line, 0, o.Package,
		"test "+o.Test+" passed at the base revision and fails against this change's code: "+seen+
			"; "+did+", so the change's own suite does not show it")
	e.Identity = policy.RuleExpectationMoved + " " + o.Package + " " + o.Test
	// An expectation is overturned by the change or not at all, so the finding
	// is absent at the base revision by construction, wherever the test is. A
	// deleted test and an untouched one sit on no line the change wrote, and
	// without this a report narrowed to the change would leave them out.
	e.State = evidence.StateNew
	return c.engine.Policy.Decorate(e)
}

// failingTests collects the identity of every test failure in a run's
// evidence.
func failingTests(items []evidence.Evidence) map[string]bool {
	out := map[string]bool{}
	for _, e := range items {
		// A row the comparison marked fixed is a test that failed at the base
		// revision and passes now.
		if e.RuleID == policy.RuleTestFailure && e.State != evidence.StateFixed {
			out[e.Identity] = true
		}
	}
	return out
}
