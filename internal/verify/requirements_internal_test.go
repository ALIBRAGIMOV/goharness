package verify

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/flow"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

const statedRequirement = `package lib_test

import "testing"

// R holds.
//
//goharness:requirement %s
func Test%s(t *testing.T) {}
`

func evaluatorFor(id string) string {
	return strings.ReplaceAll(statedRequirement, "%s", id)
}

// treeWith builds a target over a directory holding the given requirement
// files, which is all the resolution of bundles reads of a tree.
func treeWith(t *testing.T, base bool, files map[string]string) *target {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		name := filepath.Join(root, filepath.FromSlash(requirement.Dir), filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tree.Close(); err != nil {
			t.Errorf("closing the tree: %v", err)
		}
	})
	return &target{root: root, tree: tree, isBase: base}
}

func resolved(t *testing.T, r requirementRun) ([]boundBundle, requirement.Drift, *RequirementsReport) {
	t.Helper()
	report := &RequirementsReport{}
	bundles, drift := r.resolve(report)
	return bundles, drift, report
}

// TestWhichCopyOfARequirementBinds is the resolution table: the base
// revision's copy judges, what the change adds binds as its own, and a
// directory that states nothing is never a quiet absence of requirements.
func TestWhichCopyOfARequirementBinds(t *testing.T) {
	engine := &Engine{Revisions: Revisions{Base: "abc123"}}

	t.Run("the base copy judges and the edit is drift", func(t *testing.T) {
		base := treeWith(t, true, map[string]string{"lib/a_test.go": evaluatorFor("A")})
		head := treeWith(t, false, map[string]string{
			"lib/a_test.go": strings.Replace(evaluatorFor("A"), "{}", "{ t.Skip() }", 1),
			"lib/b_test.go": evaluatorFor("B"),
		})
		bundles, drift, report := resolved(t, requirementRun{engine: engine, head: head, base: base})
		if len(bundles) != 2 || bundles[0].info.Protection != ProtectionBase || bundles[1].info.Protection != ProtectionNone {
			t.Fatalf("bundles = %+v, want the base copy and then the change's addition", bundles)
		}
		if bundles[0].bundle.Root != filepath.Join(base.root, filepath.FromSlash(requirement.Dir)) {
			t.Errorf("the binding copy is read from %s, want the base tree", bundles[0].bundle.Root)
		}
		if len(bundles[1].reqs) != 1 || bundles[1].reqs[0].ID != "B" {
			t.Errorf("the change's own requirements = %+v, want only B", bundles[1].reqs)
		}
		if !slices.Equal(drift.Modified, []string{"lib/a_test.go"}) || len(report.Problems) != 0 {
			t.Errorf("drift = %+v, problems = %v; want one modified file and no problem", drift, report.Problems)
		}
	})

	t.Run("a tree emptied of requirements has removed them", func(t *testing.T) {
		base := treeWith(t, true, map[string]string{"lib/a_test.go": evaluatorFor("A")})
		head := treeWith(t, false, map[string]string{"lib/notes.txt": "nothing here states a requirement\n"})
		bundles, drift, report := resolved(t, requirementRun{engine: engine, head: head, base: base})
		if len(bundles) != 1 || bundles[0].info.Protection != ProtectionBase || !slices.Equal(drift.Removed, []string{"lib/a_test.go"}) {
			t.Errorf("bundles = %+v, drift = %+v; want the base copy still binding and its file removed", bundles, drift)
		}
		if len(report.Problems) != 0 {
			t.Errorf("problems = %v, want none: the removal is drift, and drift is reported", report.Problems)
		}
	})

	t.Run("a directory that states nothing is said to", func(t *testing.T) {
		head := treeWith(t, false, map[string]string{"lib/a_test.go": "package lib_test\n"})
		for name, base := range map[string]*target{"with no base": nil, "with an empty base": treeWith(t, true, nil)} {
			bundles, _, report := resolved(t, requirementRun{engine: engine, head: head, base: base})
			if len(bundles) != 0 || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "states no requirement") {
				t.Errorf("%s: bundles = %+v, problems = %v; want no bundle and one problem that says so", name, bundles, report.Problems)
			}
		}
	})

	t.Run("an approved digest makes the tree's copy bind", func(t *testing.T) {
		base := treeWith(t, true, map[string]string{"lib/a_test.go": evaluatorFor("A")})
		head := treeWith(t, false, map[string]string{"lib/a_test.go": strings.Replace(evaluatorFor("A"), "R holds.", "R holds, more strictly.", 1)})
		proposed, _, err := loadCommitted(head)
		if err != nil {
			t.Fatal(err)
		}
		approving := &Engine{Behaviour: Behaviour{Approved: proposed.Digest()}}
		bundles, drift, _ := resolved(t, requirementRun{engine: approving, head: head, base: base})
		if len(bundles) != 1 || bundles[0].info.Protection != ProtectionApproved || !drift.Empty() {
			t.Errorf("bundles = %+v, drift = %+v; want the approved copy and no drift", bundles, drift)
		}
		wrong := &Engine{Behaviour: Behaviour{Approved: "sha256:0000"}}
		bundles, drift, report := resolved(t, requirementRun{engine: wrong, head: head, base: base})
		if bundles[0].info.Protection != ProtectionBase || drift.Empty() || len(report.Problems) != 1 {
			t.Errorf("a digest that matches nothing: bundles = %+v, problems = %v; want the base copy and a problem", bundles, report.Problems)
		}
	})

	t.Run("one ID stated twice is a problem", func(t *testing.T) {
		head := treeWith(t, false, map[string]string{"lib/a_test.go": evaluatorFor("A")})
		outside := filepath.Join(t.TempDir(), "held")
		if err := os.MkdirAll(filepath.Join(outside, "lib"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "lib", "a_test.go"), []byte(evaluatorFor("A")), 0o600); err != nil {
			t.Fatal(err)
		}
		twice := &Engine{Behaviour: Behaviour{Requirements: outside}}
		_, _, report := resolved(t, requirementRun{engine: twice, head: head})
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "stated by two bundles") {
			t.Errorf("problems = %v, want the duplicate named", report.Problems)
		}
	})
}

// TestADirectoryInsideTheRepositoryIsNotHeldOut holds the strongest label to
// what it means. A bundle named on the command line is held out only when the
// change could not have written it.
func TestADirectoryInsideTheRepositoryIsNotHeldOut(t *testing.T) {
	head := treeWith(t, false, nil)
	r := requirementRun{engine: &Engine{GitRoot: head.root}, head: head}
	if got := r.protectionOf(filepath.Join(head.root, "reqs")); got != ProtectionNone {
		t.Errorf("a bundle inside the repository = %s, want %s", got, ProtectionNone)
	}
	if got := r.protectionOf(t.TempDir()); got != ProtectionHeldOut {
		t.Errorf("a bundle outside the repository = %s, want %s", got, ProtectionHeldOut)
	}
}

// TestTheExecutionCountInAReportIsTheOneAskedFor holds the report to a figure
// two runs agree on. The fuzzing engine prints how many inputs it ran, and for
// one count budget that figure moves by a few from run to run; what does not
// move is the count that was asked for and finished. A search that was cut
// short, by time or by finding an input, ran a number nobody can state twice,
// and states none.
func TestTheExecutionCountInAReportIsTheOneAskedFor(t *testing.T) {
	t.Parallel()
	explored := func(budget string, executions int64, incomplete bool) *evaluate.Exploration {
		return &evaluate.Exploration{Budget: budget, Workers: 2, Seeds: []int{7, 8}, Executions: executions, Incomplete: incomplete}
	}
	cases := map[string]struct {
		head evaluate.Outcome
		want int64
	}{
		"a finished search, as the engine counted it once": {evaluate.Outcome{State: evaluate.Passed, Explored: explored("2000x", 4000, false)}, 4000},
		"the same search, counted a few higher":            {evaluate.Outcome{State: evaluate.Passed, Explored: explored("2000x", 4003, false)}, 4000},
		"a search that ran out of time":                    {evaluate.Outcome{State: evaluate.Passed, Explored: explored("2000x", 1310, true)}, 0},
		"a search that stopped at a counterexample":        {evaluate.Outcome{State: evaluate.Failed, Explored: explored("2000x", 412, false)}, 0},
		"a budget of time":                                 {evaluate.Outcome{State: evaluate.Passed, Explored: explored("30s", 90211, false)}, 0},
	}
	for name, c := range cases {
		if got := boundsOf(c.head, effort{repeats: 1}).Executions; got != c.want {
			t.Errorf("%s: executions = %d, want %d", name, got, c.want)
		}
	}
}

// TestAPathAnalysisThatCoveredNothingIsAGap holds the resource-flow obligation
// to what the analysis did: a run that skipped every package it was given has
// not shown that nothing leaks.
func TestAPathAnalysisThatCoveredNothingIsAGap(t *testing.T) {
	t.Parallel()
	if gap := flowGap(flow.Stats{Packages: 0, Skipped: 53}); len(gap) != 1 || gap[0].Kind != admission.KindResourceFlow ||
		!strings.Contains(gap[0].Reason, "none of the 53 package(s)") {
		t.Errorf("flowGap of a run that covered nothing = %+v, want one gap that says so", gap)
	}
	for name, stats := range map[string]flow.Stats{
		"some packages covered": {Packages: 10, Skipped: 1},
		"nothing to analyse":    {},
	} {
		if gap := flowGap(stats); gap != nil {
			t.Errorf("%s: flowGap = %+v, want none", name, gap)
		}
	}
}
