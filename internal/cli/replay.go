package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// runReplay runs the behavioural failures a report recorded against the
// current tree, and exits the way a verification would: 0 when none of them
// fails any longer, 1 when one still does, 2 when one could not be replayed.
func runReplay(ctx context.Context, args []string, streams Streams) int {
	errOut := newPrinter(streams.Err)
	fs := flag.NewFlagSet("goharness replay", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	only := fs.String("requirement", "", "replay the failure of this requirement `ID` alone")
	dir := fs.String("dir", ".", "directory inside the module to replay on")
	jobs := fs.Int("jobs", 0, "evaluator processes to run at once; zero means half the CPUs")
	reportPath, ok := singlePositional(fs, args)
	if !ok {
		errOut.printf("%s", commandUsage("replay"))
		return ExitInconclusive
	}
	doc, err := readDocument(reportPath)
	if err != nil {
		errOut.linef("goharness replay: %v", err)
		return ExitInconclusive
	}
	failures := doc.Behaviour.Failures
	if *only != "" {
		failures = nil
		for _, failure := range doc.Behaviour.Failures {
			if failure.Requirement == *only {
				failures = append(failures, failure)
			}
		}
		if len(failures) == 0 {
			errOut.linef("goharness replay: %s records no failure of requirement %s", reportPath, *only)
			return ExitInconclusive
		}
	}
	out := newPrinter(streams.Out)
	if len(failures) == 0 {
		out.linef("%s records no behavioural failure; there is nothing to replay", reportPath)
		return exitFor(out, ExitAdmitted)
	}
	logger := newLogger(streams.Err, LogOptions{})
	results, err := verify.Replay(ctx, verify.ReplayOptions{Dir: *dir, Failures: failures, Logger: logger, Limit: *jobs})
	if err != nil {
		errOut.linef("goharness replay: %v", err)
		return ExitInconclusive
	}
	return exitFor(out, printReplay(out, results))
}

func printReplay(out *printer, results []verify.ReplayResult) int {
	code := ExitAdmitted
	for _, result := range results {
		switch result.Outcome {
		case verify.ReplayPasses:
			out.linef("PASSES      %s  passed %d of %d run(s) with the recorded input and bounds",
				result.Requirement, result.Runs-result.Failures, result.Runs)
		case verify.ReplayReproduced:
			code = ExitRejected
			out.linef("REPRODUCED  %s  failed %d of %d run(s)", result.Requirement, result.Failures, result.Runs)
			for _, line := range result.Observed[:min(len(result.Observed), 3)] {
				out.linef("    observed: %s", line)
			}
		default:
			if code == ExitAdmitted {
				code = ExitInconclusive
			}
			out.linef("UNAVAILABLE %s  %s", result.Requirement, result.Detail)
		}
	}
	out.linef("%s", replaySummary(results))
	return code
}

func replaySummary(results []verify.ReplayResult) string {
	counts := map[string]int{}
	for _, result := range results {
		counts[result.Outcome]++
	}
	parts := []string{fmt.Sprintf("%d failure(s) replayed", len(results))}
	for _, outcome := range []string{verify.ReplayReproduced, verify.ReplayPasses, verify.ReplayUnavailable} {
		if counts[outcome] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[outcome], outcome))
		}
	}
	return strings.Join(parts, ", ") + "; a replay answers for the recorded failures only, so finish with `goharness verify`"
}
