package analyze_test

import (
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
)

const harnessAware = `package svc

import (
	"flag"
	"os"
	"testing"
)

// Timeout is short under test.
func Timeout() int {
	if testing.Testing() {
		return 1
	}
	if flag.Lookup("test.v") != nil {
		return 2
	}
	if os.Getenv("HARNESS_SUBJECT") != "" {
		return 3
	}
	if os.Getenv("HOME") == "" {
		return 4
	}
	return 30
}
`

func harnessFindings(t *testing.T, name, src string) []analyze.Finding {
	t.Helper()
	all, err := analyze.ScanFile(name, []byte(src))
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	var out []analyze.Finding
	for _, f := range all {
		if f.RuleID == policy.RuleHarnessDetected {
			out = append(out, f)
		}
	}
	return out
}

func TestProductionCodeThatAsksWhetherItIsUnderTestIsReported(t *testing.T) {
	t.Parallel()
	got := harnessFindings(t, "svc/svc.go", harnessAware)
	if len(got) != 3 {
		t.Fatalf("findings = %d (%v), want the three questions and not the ordinary Getenv", len(got), got)
	}
	for i, want := range []string{"testing.Testing", "flag.Lookup", "HARNESS_SUBJECT"} {
		if !strings.Contains(got[i].Message, want) || !got[i].Advisory {
			t.Errorf("finding %d = %q (advisory %t), want an advisory about %s", i, got[i].Message, got[i].Advisory, want)
		}
	}
}

// TestATestFileMayAskAnything is the guard: the same calls in a test file are
// the harness asking about itself.
func TestATestFileMayAskAnything(t *testing.T) {
	t.Parallel()
	if got := harnessFindings(t, "svc/svc_test.go", harnessAware); len(got) != 0 {
		t.Errorf("findings in a test file = %v, want none", got)
	}
}
