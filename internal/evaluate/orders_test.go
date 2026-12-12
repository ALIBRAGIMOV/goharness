package evaluate_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

// The orders example under testdata is a small service and a bundle of
// requirements for it, written with nothing but the standard library: a
// scripted transport, a recording database driver, virtual time. It is the
// worked answer to how a failure at a boundary is put in front of code with an
// expected outcome that does not come from that code.

func ordersExample(t *testing.T) (requirement.Bundle, evaluate.Subject) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "orders"))
	if err != nil {
		t.Fatal(err)
	}
	bundleRoot := filepath.Join(root, "requirements")
	bundle, err := requirement.Load(os.DirFS(bundleRoot), bundleRoot)
	if err != nil {
		t.Fatalf("loading the example bundle: %v", err)
	}
	module := filepath.Join(root, "module")
	return bundle, evaluate.Subject{Label: "head", Root: module, Files: os.DirFS(module)}
}

// defective returns the subject with one file of the service replaced by a
// copy in which each old fragment is swapped for a wrong one.
func defective(t *testing.T, subject evaluate.Subject, file string, swaps ...string) evaluate.Subject {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(subject.Root, file))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for i := 0; i < len(swaps); i += 2 {
		if !strings.Contains(text, swaps[i]) {
			t.Fatalf("%s no longer contains %q; the defect has nothing to replace", file, swaps[i])
		}
		text = strings.Replace(text, swaps[i], swaps[i+1], 1)
	}
	wrong := filepath.Join(t.TempDir(), file)
	if err := os.WriteFile(wrong, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	subject.Label = "wrong-" + strings.TrimSuffix(file, ".go")
	subject.Replace = map[string]string{file: wrong}
	return subject
}

func failing(outcomes []evaluate.Outcome) []string {
	var out []string
	for _, o := range outcomes {
		if o.State != evaluate.Passed {
			out = append(out, o.Requirement.ID)
		}
	}
	slices.Sort(out)
	return out
}

// TestTheExampleBundleTellsEachDefectFromTheCorrectService holds the example
// to what it is for. The correct service meets every requirement, and each
// defect at a boundary is caught by the requirement written for that boundary
// and by no other.
func TestTheExampleBundleTellsEachDefectFromTheCorrectService(t *testing.T) {
	bundle, correct := ordersExample(t)
	effort := evaluate.Effort{Repeats: 1, Budget: requirement.Budget{Executions: 500}}
	run := func(subject evaluate.Subject) []evaluate.Outcome {
		t.Helper()
		// "." is where the example keeps its evaluators: the module's root package.
		outcomes, err := session(t).Evaluate(t.Context(), bundle, bundle.Requirements, subject, effort)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", subject.Label, err)
		}
		return outcomes
	}

	if broken := failing(run(correct)); len(broken) != 0 {
		t.Fatalf("the correct service fails %v", broken)
	}

	client := run(defective(t, correct, "client.go",
		// A 404 is retried like a server error.
		`return "", false, fmt.Errorf("order %s: %s", id, resp.Status)`, `return "", true, fmt.Errorf("order %s: %s", id, resp.Status)`,
		// The wait between attempts ignores the context.
		"case <-ctx.Done():\n\t\treturn ctx.Err()", "case <-time.After(d):\n\t\treturn nil",
	))
	if got, want := failing(client), []string{"CLIENT-CANCEL-ENDS-BACKOFF", "CLIENT-DOES-NOT-RETRY-CLIENT-ERRORS"}; !slices.Equal(got, want) {
		t.Errorf("the defective client fails %v, want exactly %v", got, want)
	}

	ledger := run(defective(t, correct, "ledger.go",
		// A message delivered twice is applied twice.
		"if l.seen[m.ID] {\n\t\treturn\n\t}", "",
		// A failed second statement is ignored and the transfer commits.
		"if _, err = tx.ExecContext(ctx, \"credit\", to, amount); err != nil {\n\t\treturn err\n\t}",
		"_, _ = tx.ExecContext(ctx, \"credit\", to, amount)",
	))
	if got, want := failing(ledger), []string{"LEDGER-DUPLICATES-HAVE-ONE-EFFECT", "TRANSFER-ROLLS-BACK-A-PARTIAL-WRITE"}; !slices.Equal(got, want) {
		t.Errorf("the defective ledger fails %v, want exactly %v", got, want)
	}
	for _, o := range ledger {
		if o.Requirement.ID == "LEDGER-DUPLICATES-HAVE-ONE-EFFECT" && o.Counterexample == nil {
			t.Errorf("the duplicate-delivery failure carries no input: %+v", o)
		}
	}
}
