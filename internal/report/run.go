package report

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// RunSchemaID identifies a run record. It is not a report and holds no
// finding: only what a count of runs needs.
const RunSchemaID = "goharness.run/v1"

// RunRecord is what one finished verification run leaves behind for
// `goharness stats`.
//
// It carries counts, rule IDs and the base revision, and deliberately no file
// name and no message: a record of how often the gate said no should not turn
// into a second copy of what the code said.
type RunRecord struct {
	Schema     string    `json:"schema"`
	At         time.Time `json:"at"`
	Goharness  string    `json:"goharness"`
	Module     string    `json:"module"`
	Mode       string    `json:"mode"`
	Verdict    string    `json:"verdict"`
	Sufficient bool      `json:"sufficientForCompletion"`
	// Base and Head name the two revisions, BaseCompared says whether the base
	// one was judged, and Toolchain and Linter name what judged them: the four
	// things two runs must share before their verdicts can be compared.
	Base         string `json:"base,omitempty"`
	Head         string `json:"head,omitempty"`
	BaseCompared bool   `json:"baseCompared"`
	Toolchain    string `json:"toolchain,omitempty"`
	Linter       string `json:"linter,omitempty"`
	Files        int    `json:"changedFiles"`
	DurationMs   int64  `json:"durationMs"`
	Blocking     int    `json:"blocking"`
	Advisory     int    `json:"advisory"`
	// BlockingByRule and BlockingByConsequence count the findings that stopped
	// admission, which is the part of a rejected run worth adding up.
	BlockingByRule        map[string]int `json:"blockingByRule"`
	BlockingByConsequence map[string]int `json:"blockingByConsequence"`
	// Unsettled names the claims left without evidence, and ToolFailures counts
	// the checks that could not run: together, why a run was INCONCLUSIVE.
	Unsettled    []string `json:"unsettled"`
	ToolFailures int      `json:"toolFailures"`
}

// BuildRunRecord condenses a result into its run record.
func BuildRunRecord(version string, r verify.Result, at time.Time) RunRecord {
	record := RunRecord{
		Schema: RunSchemaID, At: at.UTC().Truncate(time.Millisecond), Goharness: version,
		Module: r.Repository.ModulePath, Mode: string(r.Mode),
		Verdict: string(r.Decision.Verdict), Sufficient: r.Decision.SufficientForCompletion,
		Base: r.Change.Base, Head: r.Repository.Head, BaseCompared: r.BaseCompared,
		Toolchain: r.GoVersion, Linter: r.Golangci.Version,
		Files: len(r.Change.Files), DurationMs: r.Duration.Milliseconds(),
		BlockingByRule: map[string]int{}, BlockingByConsequence: map[string]int{},
		Unsettled: []string{}, ToolFailures: len(r.Failures),
	}
	for _, e := range r.Evidence {
		if !verify.Blocking(e) {
			record.Advisory++
			continue
		}
		record.Blocking++
		record.BlockingByRule[e.RuleID]++
		if e.Consequence != "" {
			record.BlockingByConsequence[e.Consequence]++
		}
	}
	for _, claim := range admission.ClaimsInState(r.Decision.Claims, admission.ClaimInconclusive) {
		record.Unsettled = append(record.Unsettled, string(claim.Dimension))
	}
	return record
}

// RunName is the file name a record is stored under within its day: the time
// to the millisecond, then what the run was. Two runs that finish in the same
// millisecond with the same outcome on one machine are one name, and the later
// replaces the earlier; a count that is off by one such run is the price of a
// name a person can read.
func (r RunRecord) RunName() string {
	return r.At.Format("150405.000") + "-" + r.Mode + "-" + r.Verdict
}

// RunDay is the directory a record is filed under.
func (r RunRecord) RunDay() string {
	return r.At.Format("2006-01-02")
}

// RunStats is what the records add up to.
type RunStats struct {
	Runs      int            `json:"runs"`
	ByVerdict map[string]int `json:"byVerdict"`
	ByMode    map[string]int `json:"byMode"`
	// Tasks counts the verify sequences against one base revision of one
	// module, each ending at its first ADMITTED. Admitted is how many reached
	// one, FirstPass how many reached it on the first run, and Open how many
	// have not reached it.
	Tasks     int `json:"tasks"`
	Admitted  int `json:"admitted"`
	FirstPass int `json:"firstPass"`
	Open      int `json:"open"`
	// RunsToAdmit is the median number of runs an admitted task took.
	RunsToAdmit float64 `json:"medianRunsToAdmit"`
	// MedianVerifyMs is the median duration of a verify run.
	MedianVerifyMs int64 `json:"medianVerifyMs"`
	// FirstAttemptBlocking counts, by rule and by consequence, the blocking
	// findings of each task's first run: what the gate stopped before anything
	// was repaired, counted once however many runs the repair took.
	FirstAttemptBlocking      map[string]int `json:"firstAttemptBlockingByRule"`
	FirstAttemptByConsequence map[string]int `json:"firstAttemptBlockingByConsequence"`
	From                      time.Time      `json:"from,omitzero"`
	To                        time.Time      `json:"to,omitzero"`
}

// SummarizeRuns adds the records up. Order does not matter to the caller: the
// records are sorted by time here, because a task is a sequence.
func SummarizeRuns(records []RunRecord) RunStats {
	sorted := slices.Clone(records)
	slices.SortStableFunc(sorted, func(a, b RunRecord) int { return a.At.Compare(b.At) })
	stats := RunStats{
		Runs: len(sorted), ByVerdict: map[string]int{}, ByMode: map[string]int{},
		FirstAttemptBlocking: map[string]int{}, FirstAttemptByConsequence: map[string]int{},
	}
	if len(sorted) > 0 {
		stats.From, stats.To = sorted[0].At, sorted[len(sorted)-1].At
	}
	open := map[string]int{}
	var lengths []float64
	var durations []int64
	for _, record := range sorted {
		stats.ByVerdict[record.Verdict]++
		stats.ByMode[record.Mode]++
		if record.Mode != string(verify.ModeVerify) {
			continue
		}
		durations = append(durations, record.DurationMs)
		task := record.Module + "\x00" + record.Base
		open[task]++
		if open[task] == 1 {
			stats.Tasks++
			addCounts(stats.FirstAttemptBlocking, record.BlockingByRule)
			addCounts(stats.FirstAttemptByConsequence, record.BlockingByConsequence)
		}
		if record.Verdict != string(admission.VerdictAdmitted) {
			continue
		}
		stats.Admitted++
		if open[task] == 1 {
			stats.FirstPass++
		}
		lengths = append(lengths, float64(open[task]))
		delete(open, task)
	}
	stats.Open = len(open)
	stats.RunsToAdmit = median(lengths)
	stats.MedianVerifyMs = median(durations)
	return stats
}

func addCounts(into, from map[string]int) {
	for key, n := range from {
		into[key] += n
	}
}

// median is the middle value, the mean of the middle two for an even count,
// and zero for none.
func median[T int64 | float64](values []T) T {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// WriteRunStats renders the statistics as text.
func WriteRunStats(w io.Writer, stats RunStats) error {
	var b strings.Builder
	if stats.Runs == 0 {
		b.WriteString("no runs recorded yet; every verify, audit and fast run without --no-cache leaves one record\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintf(&b, "%d run(s) from %s to %s\n", stats.Runs,
		stats.From.Local().Format("2006-01-02"), stats.To.Local().Format("2006-01-02"))
	fmt.Fprintf(&b, "  by verdict: %s\n", countsLine(stats.ByVerdict))
	fmt.Fprintf(&b, "  by mode:    %s\n", countsLine(stats.ByMode))
	if stats.Tasks > 0 {
		fmt.Fprintf(&b, "\n%d task(s): verify runs against one base revision, up to the first ADMITTED\n", stats.Tasks)
		fmt.Fprintf(&b, "  admitted:             %d, of which %d on the first run (%s)\n",
			stats.Admitted, stats.FirstPass, percent(stats.FirstPass, stats.Admitted))
		fmt.Fprintf(&b, "  not admitted yet:     %d\n", stats.Open)
		fmt.Fprintf(&b, "  median runs to admit: %.1f\n", stats.RunsToAdmit)
		fmt.Fprintf(&b, "  median verify time:   %s\n",
			(time.Duration(stats.MedianVerifyMs) * time.Millisecond).Round(time.Second))
	}
	if len(stats.FirstAttemptBlocking) > 0 {
		b.WriteString("\nblocking findings on a task's first run, counted once per task:\n")
		fmt.Fprintf(&b, "  by consequence: %s\n", countsLine(stats.FirstAttemptByConsequence))
		for _, rule := range byCountThenName(stats.FirstAttemptBlocking) {
			fmt.Fprintf(&b, "  %-24s %d\n", rule, stats.FirstAttemptBlocking[rule])
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteRunStatsJSON renders the statistics as one JSON document.
func WriteRunStatsJSON(w io.Writer, stats RunStats) error {
	if err := writeDocument(w, stats); err != nil {
		return fmt.Errorf("writing the run statistics: %w", err)
	}
	return nil
}

func percent(part, whole int) string {
	if whole == 0 {
		return "none admitted"
	}
	return fmt.Sprintf("%d%%", part*100/whole)
}

func countsLine(counts map[string]int) string {
	parts := make([]string, 0, len(counts))
	for _, key := range byCountThenName(counts) {
		parts = append(parts, fmt.Sprintf("%s %d", key, counts[key]))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func byCountThenName(counts map[string]int) []string {
	keys := slices.Collect(maps.Keys(counts))
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), strings.Compare(a, b))
	})
	return keys
}
