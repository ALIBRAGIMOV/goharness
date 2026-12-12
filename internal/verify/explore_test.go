package verify_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

func part(shard string, results ...verify.ExplorationResult) verify.Exploration {
	return verify.Exploration{
		Schema: verify.ExplorationSchemaID, BundleDigest: "sha256:b", Revision: "r1", Budget: "100x",
		Shards: []string{shard}, Results: results,
	}
}

func found(id string, seed int, executions int64, input string) verify.ExplorationResult {
	res := verify.ExplorationResult{
		Requirement: id, Package: "lib", Function: "Fuzz" + id, Replay: "passed", Seeds: []int{seed}, Executions: executions,
	}
	if input != "" {
		res.Input = &verify.FailureInput{File: "testdata/fuzz/Fuzz" + id + "/" + input, Content: "go test fuzz v1\nint(" + input + ")\n", Seed: seed}
		res.Class = "counterexample"
	}
	return res
}

// TestMergingShardsDoesNotDependOnTheirOrder holds what lets a search run on
// several machines: the parts fold into the same document whichever arrives
// first, and the counterexample kept is the lowest seed's and not the fastest
// machine's.
func TestMergingShardsDoesNotDependOnTheirOrder(t *testing.T) {
	first := part("1/2", found("A", 11, 100, ""), found("B", 21, 100, "7"))
	second := part("2/2", found("A", 12, 100, "9"), found("B", 20, 100, "3"))

	forward, err := verify.MergeExplorations([]verify.Exploration{first, second})
	if err != nil {
		t.Fatalf("MergeExplorations: %v", err)
	}
	backward, err := verify.MergeExplorations([]verify.Exploration{second, first})
	if err != nil {
		t.Fatalf("MergeExplorations: %v", err)
	}
	if len(forward.Results) != 2 || forward.Results[0].Requirement != "A" || forward.Results[1].Requirement != "B" {
		t.Fatalf("results = %+v, want A then B", forward.Results)
	}
	for i := range forward.Results {
		f, b := forward.Results[i], backward.Results[i]
		if !slices.Equal(f.Seeds, b.Seeds) || f.Executions != b.Executions || f.Input.Content != b.Input.Content {
			t.Errorf("%s merged differently in the two orders: %+v and %+v", f.Requirement, f, b)
		}
		if f.Executions != 200 || len(f.Seeds) != 2 {
			t.Errorf("%s = %d input(s) from %v, want both parts counted", f.Requirement, f.Executions, f.Seeds)
		}
	}
	if b := forward.Results[1]; b.Input.Seed != 20 || !strings.Contains(b.Input.Content, "int(3)") {
		t.Errorf("B kept seed %d, want the lowest seed's counterexample", b.Input.Seed)
	}
	if !slices.Equal(forward.Shards, []string{"1/2", "2/2"}) {
		t.Errorf("shards = %v, want both named", forward.Shards)
	}
}

func TestPartsOfDifferentSearchesAreNotMerged(t *testing.T) {
	base := part("1/2", found("A", 1, 10, ""))
	other := part("2/2", found("A", 2, 10, ""))
	other.Revision = "r2"
	if _, err := verify.MergeExplorations([]verify.Exploration{base, other}); err == nil || !strings.Contains(err.Error(), "not of one search") {
		t.Errorf("merging two revisions: err = %v, want a refusal", err)
	}
	if _, err := verify.MergeExplorations([]verify.Exploration{base, base}); err == nil || !strings.Contains(err.Error(), "appears twice") {
		t.Errorf("merging one shard twice: err = %v, want a refusal", err)
	}
	if _, err := verify.MergeExplorations(nil); err == nil {
		t.Error("merging nothing succeeded")
	}
}

func TestCounterexamplesAreWrittenWhereTheirEvaluatorLooks(t *testing.T) {
	dir := t.TempDir()
	written, err := verify.WriteCorpus(dir, part("1/1", found("A", 1, 10, ""), found("B", 2, 10, "5")))
	if err != nil {
		t.Fatalf("WriteCorpus: %v", err)
	}
	want := "lib/testdata/fuzz/FuzzB/5"
	if !slices.Equal(written, []string{want}) {
		t.Fatalf("written = %v, want only %s", written, want)
	}
	content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(want)))
	if err != nil || !strings.HasPrefix(string(content), "go test fuzz v1\n") {
		t.Errorf("corpus file = %q, %v; want the input go test replays", content, err)
	}
}

// bandedDouble is wrong only in the middle of its range, where no boundary
// input lands, so a verification at quick depth passes it and only a search
// finds the defect.
const (
	bandedDouble = `package lib

// Double returns twice its argument.
func Double(v int64) int64 {
	if v > 150 && v < 170 {
		return v
	}
	return 2 * v
}
`
	doubleRequirement = `package lib_test

import (
	"testing"

	"example.com/fixture/lib"
)

// Double returns twice its argument.
//
//goharness:requirement DOUBLE
func FuzzDouble(f *testing.F) {
	f.Add(int64(100))
	f.Fuzz(func(t *testing.T, v int64) {
		if v > 1<<40 || v < -(1<<40) {
			return
		}
		if got := lib.Double(v); got != 2*v {
			t.Fatalf("Double(%d) = %d, want %d", v, got, 2*v)
		}
	})
}
`
)

// TestWhatASearchFindsBecomesEvidenceOnlyInTheBundle is the whole path of a
// search. The defect is out of reach of the inputs a quick verification runs,
// so that verification admits the change; two shards of a search, merged, find
// an input that breaks the requirement; and the input changes a verdict only
// once it has been written into the bundle, where the next verification
// replays it and rejects the same tree.
func TestWhatASearchFindsBecomesEvidenceOnlyInTheBundle(t *testing.T) {
	useGolangci(t)
	bundle := heldOut(t, map[string]string{"lib/double_test.go": doubleRequirement})
	f := newFixture(t)
	f.write("lib/double.go", "package lib\n\n// Double returns twice its argument.\nfunc Double(v int64) int64 { return v + v }\n")
	f.commit("a correct doubling")
	f.write("lib/double.go", bandedDouble)

	quick := verify.Behaviour{Requirements: bundle, Depth: verify.DepthQuick}
	requireVerdict(t, runBehaviour(t, f, quick), admission.VerdictAdmitted)

	budget, err := requirement.ParseBudget("3000x")
	if err != nil {
		t.Fatal(err)
	}
	var parts []verify.Exploration
	for index := range 2 {
		part, err := verify.Explore(t.Context(), verify.ExploreOptions{
			Dir: f.verifyDir(), Requirements: bundle, Budget: budget, Workers: 2,
			Shard: evaluate.Shard{Index: index + 1, Count: 2},
		})
		if err != nil {
			t.Fatalf("Explore shard %d: %v", index+1, err)
		}
		parts = append(parts, part)
	}
	merged, err := verify.MergeExplorations(parts)
	if err != nil {
		t.Fatalf("MergeExplorations: %v", err)
	}
	if len(merged.Results) != 1 || merged.Results[0].Input == nil || len(merged.Results[0].Seeds) != 2 {
		t.Fatalf("merged search = %+v, want one requirement searched from two seeds with an input that breaks it", merged.Results)
	}
	requireVerdict(t, runBehaviour(t, f, quick), admission.VerdictAdmitted)

	written, err := verify.WriteCorpus(bundle, merged)
	if err != nil || len(written) != 1 {
		t.Fatalf("WriteCorpus = %v, %v; want the one input written", written, err)
	}
	replayed := runBehaviour(t, f, quick)
	requireVerdict(t, replayed, admission.VerdictRejected)
	got := requirementResult(t, replayed, "DOUBLE")
	if got.Status != verify.StatusViolated || got.Transition != verify.TransitionRegressed || got.Failure == nil || got.Failure.Input == nil {
		t.Fatalf("DOUBLE = %s/%s with failure %+v, want violated/regressed with the input recorded", got.Status, got.Transition, got.Failure)
	}
}
