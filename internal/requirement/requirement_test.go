package requirement_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

const retryEvaluator = `package retry_test

import "testing"

// Retry makes no further attempt once its context is cancelled.
//
//goharness:requirement RETRY-CANCEL
//goharness:source https://example.invalid/issues/194
//goharness:change fix
func TestRetryStopsAfterCancel(t *testing.T) {}

// Every delay stays inside the configured bounds.
//
//goharness:requirement RETRY-BOUNDS
//goharness:budget 5000x
//goharness:timeout 90s
func FuzzDelayBounds(f *testing.F) {}

func TestHelperIsNotARequirement(t *testing.T) {}
`

func bundleOf(t *testing.T, files map[string]string) requirement.Bundle {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	bundle, err := requirement.Load(fsys, "/bundle")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return bundle
}

func TestLoadReadsDirectivesAndStatement(t *testing.T) {
	bundle := bundleOf(t, map[string]string{
		"retry/cancel_test.go":      retryEvaluator,
		"retry/testdata/golden.txt": "ok\n",
		"internal/kit/kit.go":       "package kit\n",
	})

	if got := len(bundle.Requirements); got != 2 {
		t.Fatalf("requirements = %d, want the two functions that carry an ID", got)
	}
	bounds, cancel := bundle.Requirements[0], bundle.Requirements[1]
	if cancel.ID != "RETRY-CANCEL" || cancel.Change != requirement.ChangeFix || cancel.Kind != requirement.KindTest {
		t.Errorf("cancel requirement = %+v, want RETRY-CANCEL, fix, test", cancel)
	}
	if cancel.Statement != "Retry makes no further attempt once its context is cancelled." {
		t.Errorf("statement = %q, want the doc comment without its directives", cancel.Statement)
	}
	if cancel.Dir != "retry" || cancel.Location() != "retry/cancel_test.go:10" {
		t.Errorf("located at %s in %s, want retry/cancel_test.go:10 in retry", cancel.Location(), cancel.Dir)
	}
	if bounds.Kind != requirement.KindFuzz || bounds.Budget.Executions != 5000 || bounds.Timeout != 90*time.Second {
		t.Errorf("bounds requirement = %+v, want a fuzz evaluator with 5000x and 90s", bounds)
	}
	if got := bundle.Fixtures("retry"); !slices.Equal(got, []string{"retry/testdata/golden.txt"}) {
		t.Errorf("fixtures = %v, want the one file beside the evaluator", got)
	}
	if got := bundle.GoFiles(); len(got) != 2 {
		t.Errorf("Go files = %v, want the evaluator and the support package", got)
	}
}

func TestLoadRefusesWhatItCannotReadInFull(t *testing.T) {
	cases := map[string]struct {
		source string
		want   string
	}{
		"unknown directive": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n//goharness:chnage fix\nfunc TestA(t *testing.T) {}\n",
			"unknown directive",
		},
		"no ID": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:change fix\nfunc TestA(t *testing.T) {}\n",
			"no //goharness:requirement ID",
		},
		"no statement": {
			"package p\nimport \"testing\"\n//goharness:requirement A\nfunc TestA(t *testing.T) {}\n",
			"no statement",
		},
		"not an evaluator": {
			"package p\n// S.\n//\n//goharness:requirement A\nfunc helper() {}\n",
			"not a top-level Test or Fuzz function",
		},
		"budget on a test": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n//goharness:budget 10x\nfunc TestA(t *testing.T) {}\n",
			"only a Fuzz evaluator",
		},
		"escaping subject": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n//goharness:subject ../other\nfunc TestA(t *testing.T) {}\n",
			"inside the module",
		},
		"detached directives": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n\nfunc TestA(t *testing.T) {}\n",
			"not attached to a function",
		},
		"nothing stated": {
			"package p\nimport \"testing\"\nfunc TestA(t *testing.T) {}\n",
			"states no requirement",
		},
		"domain on a test": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n//goharness:domain n=0..3\nfunc TestA(t *testing.T) {}\n",
			"only a Fuzz evaluator can be run over",
		},
		"inverted domain": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\n//goharness:domain n=5..3\nfunc FuzzA(f *testing.F) {}\n",
			"low not above high",
		},
		"duplicate ID": {
			"package p\nimport \"testing\"\n// S.\n//\n//goharness:requirement A\nfunc TestA(t *testing.T) {}\n" +
				"// S.\n//\n//goharness:requirement A\nfunc TestB(t *testing.T) {}\n",
			"declared twice",
		},
		"its own TestMain beside the code it judges": {
			"package p\nimport (\n\t\"os\"\n\t\"testing\"\n)\n// S.\n//\n//goharness:requirement A\nfunc TestA(t *testing.T) {}\n" +
				"func TestMain(m *testing.M) { os.Exit(m.Run()) }\n",
			"declares TestMain in a package that is linked into the code it judges",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fsys := fstest.MapFS{"p/a_test.go": &fstest.MapFile{Data: []byte(tc.source)}}
			_, err := requirement.Load(fsys, "/bundle")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want one that says %q", err, tc.want)
			}
		})
	}
}

func TestDigestFollowsEveryByte(t *testing.T) {
	files := map[string]string{"retry/cancel_test.go": retryEvaluator, "retry/testdata/golden.txt": "ok\n"}
	first := bundleOf(t, files).Digest()
	if again := bundleOf(t, files).Digest(); again != first {
		t.Fatalf("digest of the same files = %s then %s", first, again)
	}
	files["retry/testdata/golden.txt"] = "changed\n"
	if moved := bundleOf(t, files).Digest(); moved == first {
		t.Error("digest did not move when a fixture did: an expected outcome could be rewritten unseen")
	}
}

func TestCompareNamesWhatAProposedCopyDidToTheBindingOne(t *testing.T) {
	binding := bundleOf(t, map[string]string{
		"retry/cancel_test.go":      retryEvaluator,
		"retry/testdata/golden.txt": "ok\n",
		"retry/helper_test.go":      "package retry_test\n",
	})
	proposed := bundleOf(t, map[string]string{
		"retry/cancel_test.go":      strings.Replace(retryEvaluator, "{}", "{ t.Skip() }", 1),
		"retry/testdata/golden.txt": "ok\n",
		"retry/extra_test.go":       "package retry_test\n",
	})

	drift := requirement.Compare(binding, proposed)
	if !slices.Equal(drift.Modified, []string{"retry/cancel_test.go"}) ||
		!slices.Equal(drift.Removed, []string{"retry/helper_test.go"}) ||
		!slices.Equal(drift.Added, []string{"retry/extra_test.go"}) {
		t.Errorf("drift = %+v, want one file modified, one removed, one added", drift)
	}
	if got := binding.DeclaredIn("retry/cancel_test.go"); !slices.Equal(got, []string{"RETRY-BOUNDS", "RETRY-CANCEL"}) {
		t.Errorf("declared in the modified file = %v, want both requirements", got)
	}
	if !requirement.Compare(binding, binding).Empty() {
		t.Error("a bundle differs from itself")
	}
}

func TestBudgetReadsBothFormsAndNothingElse(t *testing.T) {
	count, err := requirement.ParseBudget("2000x")
	if err != nil || count.Executions != 2000 || !count.Reproducible() || count.String() != "2000x" {
		t.Errorf("ParseBudget(2000x) = %+v, %v", count, err)
	}
	timed, err := requirement.ParseBudget("30s")
	if err != nil || timed.Duration != 30*time.Second || timed.Reproducible() {
		t.Errorf("ParseBudget(30s) = %+v, %v; a duration is not reproducible", timed, err)
	}
	if none, err := requirement.ParseBudget("0"); err != nil || !none.IsZero() {
		t.Errorf("ParseBudget(0) = %+v, %v, want no exploration", none, err)
	}
	for _, bad := range []string{"", "fast", "-3x", "x", "-1s"} {
		if _, err := requirement.ParseBudget(bad); !errors.Is(err, requirement.ErrBudget) {
			t.Errorf("ParseBudget(%q) error = %v, want ErrBudget", bad, err)
		}
	}
}

func TestPackagesGroupByBinary(t *testing.T) {
	reqs := []requirement.Requirement{
		{ID: "A", Dir: "retry"}, {ID: "B", Dir: "api", Subject: "cmd/server"}, {ID: "C", Dir: "retry"},
	}
	pkgs := requirement.Packages(reqs)
	if len(pkgs) != 2 || pkgs[0].Dir != "api" || len(pkgs[1].Requirements) != 2 {
		t.Errorf("packages = %+v, want api and retry, the second with two requirements", pkgs)
	}
}

func TestADomainIsReadPerArgument(t *testing.T) {
	bundle := bundleOf(t, map[string]string{"p/a_test.go": "package p\nimport \"testing\"\n// S.\n//\n" +
		"//goharness:requirement A\n//goharness:domain state=0..5 event=-1..7\nfunc FuzzA(f *testing.F) {}\n"})
	req := bundle.Requirements[0]
	want := []requirement.Range{{Name: "state", Low: 0, High: 5}, {Name: "event", Low: -1, High: 7}}
	if !req.Exhaustive() || !slices.Equal(req.Domain, want) {
		t.Errorf("domain = %+v, want %+v", req.Domain, want)
	}
}

// TestAStandaloneEvaluatorKeepsItsOwnTestMain is the guard on the refusal: a
// package built on its own holds none of the candidate's code, so its TestMain
// is nobody's to take, and a method of that name is not the function.
func TestAStandaloneEvaluatorKeepsItsOwnTestMain(t *testing.T) {
	fsys := fstest.MapFS{
		"cli/a_test.go": &fstest.MapFile{Data: []byte("package cli\nimport (\n\t\"os\"\n\t\"testing\"\n)\n" +
			"// S.\n//\n//goharness:requirement A\n//goharness:subject cmd/tool\nfunc TestA(t *testing.T) {}\n" +
			"func TestMain(m *testing.M) { os.Exit(m.Run()) }\n")},
		"lib/b_test.go": &fstest.MapFile{Data: []byte("package lib\nimport \"testing\"\n" +
			"// S.\n//\n//goharness:requirement B\nfunc TestB(t *testing.T) {}\n" +
			"type suite struct{}\nfunc (suite) TestMain(m *testing.M) {}\n")},
	}
	bundle, err := requirement.Load(fsys, "/bundle")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, _ := bundle.Lookup("B"); got.Package != "lib" {
		t.Errorf("package of B = %q, want the package clause of its file", got.Package)
	}
}
