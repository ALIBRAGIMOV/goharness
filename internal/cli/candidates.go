package cli

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// runCandidates judges several revisions against one copy of the requirements
// and prints them side by side.
func runCandidates(ctx context.Context, args []string, streams Streams) int {
	errOut := newPrinter(streams.Err)
	fs := flag.NewFlagSet("goharness candidates", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	flags := &verifyFlags{}
	fs.StringVar(&flags.dir, "dir", ".", "directory inside the module")
	fs.StringVar(&flags.base, "base", "", "the `REV` every candidate is a change against")
	fs.StringVar(&flags.requirements, "requirements", "", "a `DIR` of requirements; default is what the base revision commits")
	fs.StringVar(&flags.depth, "depth", "", "how far behavioural evidence searches: quick, standard or deep")
	fs.StringVar(&flags.budget, "budget", "", "generated inputs per property and seed")
	fs.IntVar(&flags.workers, "workers", 0, "independent seeds each property is explored from")
	fs.IntVar(&flags.jobs, "jobs", 0, "evaluator processes to run at once; zero means half the CPUs")
	fs.BoolVar(&flags.asJSON, "json", false, "print the outcomes as JSON")
	revisions, ok := positionals(fs, args)
	if !ok || len(revisions) == 0 || flags.base == "" {
		errOut.printf("%s", commandUsage("candidates"))
		return ExitInconclusive
	}
	behaviour, err := flags.behaviour()
	if err != nil {
		errOut.linef("goharness candidates: %v", err)
		return ExitInconclusive
	}
	outcomes, err := verify.Candidates(ctx, verify.CandidatesOptions{
		Dir: flags.dir, Base: flags.base, Requirements: flags.requirements,
		Revisions: revisions, Behaviour: behaviour, Limit: flags.jobs,
	})
	if err != nil {
		errOut.linef("goharness candidates: %v", err)
		return ExitInconclusive
	}
	out := newPrinter(streams.Out)
	if flags.asJSON {
		encoded, err := json.Marshal(outcomes, json.Deterministic(true), jsontext.Multiline(true), jsontext.WithIndent("  "))
		if err != nil {
			errOut.linef("goharness candidates: %v", err)
			return ExitInconclusive
		}
		out.printf("%s\n", encoded)
		return exitFor(out, candidatesExit(outcomes))
	}
	for _, o := range outcomes {
		out.linef("%-24s %s  %d met, %d violated, %d unverifiable", o.Revision, shortCommit(o.Commit), o.Met, o.Violated, o.Unverifiable)
		for _, res := range o.Requirements {
			if res.Status == verify.StatusMet {
				continue
			}
			out.linef("    %-12s %s  %s", res.Status, res.ID, strings.Join(append(res.Observed[:min(len(res.Observed), 1)], res.Reason), "; "))
		}
	}
	out.linef("%s", candidatesSummary(outcomes))
	return exitFor(out, candidatesExit(outcomes))
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

// candidatesExit is 0 when at least one candidate meets every requirement, 1
// when none does, and 2 when none does and something could not be verified.
func candidatesExit(outcomes []verify.CandidateOutcome) int {
	code := ExitRejected
	for _, o := range outcomes {
		switch {
		case o.Violated == 0 && o.Unverifiable == 0:
			return ExitAdmitted
		case o.Violated == 0:
			code = ExitInconclusive
		}
	}
	return code
}

func candidatesSummary(outcomes []verify.CandidateOutcome) string {
	var meeting []string
	for _, o := range outcomes {
		if o.Violated == 0 && o.Unverifiable == 0 {
			meeting = append(meeting, o.Revision)
		}
	}
	if len(meeting) == 0 {
		return "no candidate meets every requirement"
	}
	return fmt.Sprintf("%d of %d candidate(s) meet every requirement: %s; the one you choose still has to pass `goharness verify`",
		len(meeting), len(outcomes), strings.Join(meeting, ", "))
}
