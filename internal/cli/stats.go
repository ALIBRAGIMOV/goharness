package cli

import (
	"encoding/json/v2"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/ALIBRAGIMOV/goharness/internal/report"
	"github.com/ALIBRAGIMOV/goharness/internal/toolcache"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// DefaultStatsDays is how far back `goharness stats` looks unless told.
const DefaultStatsDays = 30

// recordRun files one record of a finished run in the cache.
//
// It runs after the report has been rendered and the exit code decided, and it
// can change neither: a record that cannot be written is logged and the run
// keeps its verdict. Nothing a verification command reads ever comes from
// these files, which is what lets a read-only command write them.
func recordRun(logger *slog.Logger, result verify.Result, at time.Time) {
	cache, err := toolcache.Open()
	if err != nil {
		logger.Warn("run not recorded", slog.Any("error", err))
		return
	}
	record := report.BuildRunRecord(Version, result, at)
	if err := cache.WriteRun(record.RunDay(), record.RunName(), record); err != nil {
		logger.Warn("run not recorded", slog.Any("error", err))
	}
}

func runStats(args []string, streams Streams) int {
	errOut := newPrinter(streams.Err)
	fs := flag.NewFlagSet("goharness stats", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	days := fs.Int("days", DefaultStatsDays, "how many days back to count; zero means every record")
	module := fs.String("module", "", "count only the runs of this module path")
	asJSON := fs.Bool("json", false, "emit the statistics as one JSON document")
	forget := fs.Bool("clear", false, "delete every run record and exit")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *days < 0 {
		errOut.printf("%s", commandUsage("stats"))
		return ExitInconclusive
	}
	cache, err := toolcache.Open()
	if err != nil {
		errOut.linef("goharness stats: %v", err)
		return ExitInconclusive
	}
	out := newPrinter(streams.Out)
	if *forget {
		removed, err := cache.ClearRuns()
		if err != nil {
			errOut.linef("goharness stats: %v", err)
			return ExitInconclusive
		}
		out.linef("deleted %d run record(s) from %s", removed, cache.RunsDir())
		return exitFor(out, ExitAdmitted)
	}
	records, err := readRunRecords(cache, statsFilter{module: *module, since: sinceDays(*days, time.Now())})
	if err != nil {
		errOut.linef("goharness stats: %v", err)
		return ExitInconclusive
	}
	stats := report.SummarizeRuns(records)
	write := report.WriteRunStats
	if *asJSON {
		write = report.WriteRunStatsJSON
	}
	if err := write(streams.Out, stats); err != nil {
		errOut.linef("goharness stats: %v", err)
		return ExitInconclusive
	}
	return ExitAdmitted
}

// sinceDays is the instant a look-back of days begins, and the zero time for
// a look-back without a limit.
func sinceDays(days int, now time.Time) time.Time {
	if days == 0 {
		return time.Time{}
	}
	return now.AddDate(0, 0, -days)
}

// statsFilter selects the records a count is over.
type statsFilter struct {
	module string
	since  time.Time
}

func (f statsFilter) keeps(record report.RunRecord) bool {
	if f.module != "" && record.Module != f.module {
		return false
	}
	return !record.At.Before(f.since)
}

// readRunRecords loads the records a filter keeps. A file that is not a run
// record of this schema ends the count with an error naming it: a statistic
// over an unknown number of unread files is not one.
func readRunRecords(cache *toolcache.Cache, filter statsFilter) ([]report.RunRecord, error) {
	files, err := cache.RunFiles()
	if err != nil {
		return nil, err
	}
	var out []report.RunRecord
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		var record report.RunRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return nil, fmt.Errorf("decoding %s: %w", path, err)
		}
		if record.Schema != report.RunSchemaID {
			return nil, fmt.Errorf("%s declares schema %q, want %s", path, record.Schema, report.RunSchemaID)
		}
		if filter.keeps(record) {
			out = append(out, record)
		}
	}
	return out, nil
}
