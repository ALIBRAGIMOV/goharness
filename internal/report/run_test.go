package report_test

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// TestRunRecordHoldsCountsAndNoCode holds the promise the record is written
// under: what it keeps of a run is how it went, never what the code said.
func TestRunRecordHoldsCountsAndNoCode(t *testing.T) {
	t.Parallel()
	result := verify.Result{
		Mode: verify.ModeVerify,
		Evidence: []evidence.Evidence{
			{
				RuleID: "GCL-errcheck", File: "internal/billing/secret_ledger.go",
				Message:        "Error return value of `ledger.Write` is not checked",
				Classification: evidence.ClassificationRequired, Consequence: evidence.ConsequenceSilentLoss,
				State: evidence.StateNew,
			},
			{RuleID: "GH-SIMP-001", File: "internal/billing/secret_ledger.go", Classification: evidence.ClassificationAdvisory},
		},
		Decision: admission.AdmissionDecision{
			Verdict: admission.VerdictRejected,
			Claims:  []admission.QualityClaim{{Dimension: admission.DimSecurity, State: admission.ClaimInconclusive}},
		},
		Duration: 90 * time.Second,
	}
	result.Repository.ModulePath = "example.com/app"
	result.Change.Base = "abc123"
	result.Change.Files = []string{"internal/billing/secret_ledger.go"}

	record := report.BuildRunRecord("9.9.9", result, time.Date(2026, 12, 11, 10, 30, 5, 0, time.UTC))
	if record.Verdict != "REJECTED" || record.Blocking != 1 || record.Advisory != 1 || record.Files != 1 {
		t.Errorf("record = %+v, want REJECTED with one blocking and one advisory finding over one file", record)
	}
	if record.BlockingByRule["GCL-errcheck"] != 1 || record.BlockingByConsequence[evidence.ConsequenceSilentLoss] != 1 {
		t.Errorf("record blocking counts = %v, %v, want the one errcheck silent loss",
			record.BlockingByRule, record.BlockingByConsequence)
	}
	if len(record.Unsettled) != 1 || record.Unsettled[0] != "security" {
		t.Errorf("record unsettled = %v, want the security claim", record.Unsettled)
	}
	if got := record.RunDay() + "/" + record.RunName(); got != "2026-12-11/103005.000-verify-REJECTED" {
		t.Errorf("record is filed as %q, want 2026-12-11/103005.000-verify-REJECTED", got)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("encoding the record: %v", err)
	}
	for _, leak := range []string{"secret_ledger", "ledger.Write"} {
		if strings.Contains(string(encoded), leak) {
			t.Errorf("record carries %q from the code under verification:\n%s", leak, encoded)
		}
	}
}

func TestRunStatsFollowATaskToItsFirstAdmission(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	run := func(minutes int, base, verdict string, blocking map[string]int) report.RunRecord {
		return report.RunRecord{
			At: at(minutes), Module: "example.com/app", Mode: "verify", Verdict: verdict, Base: base,
			DurationMs: int64(60000 + 1000*minutes), BlockingByRule: blocking,
		}
	}
	records := []report.RunRecord{
		// Out of order on purpose: a task is a sequence in time.
		run(5, "aaa", "ADMITTED", nil),
		run(1, "aaa", "REJECTED", map[string]int{"GCL-errcheck": 3}),
		run(3, "aaa", "REJECTED", map[string]int{"GCL-errcheck": 1}),
		// The same base again after an admission is a second task.
		run(7, "aaa", "ADMITTED", nil),
		run(9, "bbb", "INCONCLUSIVE", nil),
		{At: at(11), Module: "example.com/app", Mode: "audit", Verdict: "REJECTED"},
	}
	stats := report.SummarizeRuns(records)

	if stats.Runs != 6 || stats.ByVerdict["ADMITTED"] != 2 || stats.ByMode["audit"] != 1 {
		t.Errorf("SummarizeRuns counted %d runs, verdicts %v, modes %v", stats.Runs, stats.ByVerdict, stats.ByMode)
	}
	if stats.Tasks != 3 || stats.Admitted != 2 || stats.FirstPass != 1 || stats.Open != 1 {
		t.Errorf("SummarizeRuns tasks = %d, admitted = %d, first pass = %d, open = %d, want 3, 2, 1, 1",
			stats.Tasks, stats.Admitted, stats.FirstPass, stats.Open)
	}
	if stats.RunsToAdmit != 2 {
		t.Errorf("SummarizeRuns median runs to admit = %v, want 2: one task took three runs and one took one", stats.RunsToAdmit)
	}
	if got := stats.FirstAttemptBlocking["GCL-errcheck"]; got != 3 {
		t.Errorf("SummarizeRuns first-attempt errcheck = %d, want 3: the repair runs must not be counted again", got)
	}
}
