package cli_test

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/cli"
	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// TestBehaviouralFlagsAreRefusedBeforeAnythingRuns holds a misspelt depth or
// budget to an argument error. Accepted as a default, either would be a run
// that searched less than its caller asked for and did not say so.
func TestBehaviouralFlagsAreRefusedBeforeAnythingRuns(t *testing.T) {
	cases := map[string][]string{
		"unknown --depth":   {"verify", "--depth", "thorough"},
		"--budget":          {"verify", "--budget", "plenty"},
		"--workers must be": {"verify", "--workers", "-2"},
		"--shard":           {"explore", "--shard", "3/2"},
		"--budget: ":        {"explore", "--budget", "-5x"},
	}
	for want, args := range cases {
		code, out, errOut := invoke(t, args...)
		if code != cli.ExitInconclusive || !strings.Contains(errOut, want) || out != "" {
			t.Errorf("%v: exit = %d, stdout %q, stderr %q; want exit 2 and a message with %q", args, code, out, errOut, want)
		}
	}
}

func writeReport(t *testing.T, doc report.Document) string {
	t.Helper()
	doc.Schema = report.SchemaID
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(name, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestReplayOfAReportWithNoFailureSaysSo(t *testing.T) {
	code, out, _ := invoke(t, "replay", writeReport(t, report.Document{}))
	if code != cli.ExitAdmitted || !strings.Contains(out, "records no behavioural failure") {
		t.Errorf("exit = %d, output %q; want 0 and a plain statement", code, out)
	}
}

func TestReplayNamesARequirementTheReportDoesNotHold(t *testing.T) {
	doc := report.Document{Behaviour: report.Behaviour{Failures: []verify.BehaviourFailure{{Requirement: "A"}}}}
	code, _, errOut := invoke(t, "replay", "--requirement", "B", writeReport(t, doc))
	if code != cli.ExitInconclusive || !strings.Contains(errOut, "records no failure of requirement B") {
		t.Errorf("exit = %d, stderr %q; want 2 and the requirement named", code, errOut)
	}
}

// TestAFailureWhoseBundleIsGoneIsUnavailableAndNotPassed covers the replay
// that cannot be run as recorded. It is neither reproduced nor repaired, and
// the exit code has to say so.
func TestAFailureWhoseBundleIsGoneIsUnavailableAndNotPassed(t *testing.T) {
	dir := newFixtureRepo(t)
	doc := report.Document{Behaviour: report.Behaviour{Failures: []verify.BehaviourFailure{{
		Requirement: "A",
		Provenance: verify.FailureProvenance{
			Protection: verify.ProtectionHeldOut, Location: filepath.Join(t.TempDir(), "gone"), BundleDigest: "sha256:x",
		},
		Bounds: verify.RequirementBounds{Repeats: 1},
	}}}}
	code, out, errOut := invoke(t, "replay", "--dir", dir, writeReport(t, doc))
	if code != cli.ExitInconclusive || !strings.Contains(out, "UNAVAILABLE A") {
		t.Errorf("exit = %d, stdout %q, stderr %q; want 2 and UNAVAILABLE", code, out, errOut)
	}
}

func TestCandidatesNeedsABaseAndARevision(t *testing.T) {
	for _, args := range [][]string{{"candidates"}, {"candidates", "main"}, {"candidates", "--base", "main"}} {
		code, _, errOut := invoke(t, args...)
		if code != cli.ExitInconclusive || !strings.Contains(errOut, "usage: goharness candidates") {
			t.Errorf("%v: exit = %d, stderr %q; want the usage and exit 2", args, code, errOut)
		}
	}
}

func TestEveryBehaviouralTopicHasHelp(t *testing.T) {
	for topic, want := range map[string]string{
		"replay":       "REPRODUCED",
		"explore":      "--shard I/N",
		"candidates":   "side by side",
		"requirements": "//goharness:requirement",
		"verify":       "--approve-requirements",
	} {
		code, out, _ := invoke(t, "help", topic)
		if code != cli.ExitAdmitted || !strings.Contains(out, want) {
			t.Errorf("help %s: exit = %d, want text that mentions %q", topic, code, want)
		}
	}
}
