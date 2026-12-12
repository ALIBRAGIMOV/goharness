package cli

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// DefaultExploreBudget is what a search spends on each property from each seed
// when nothing else is asked for.
const DefaultExploreBudget = "20000x"

type exploreFlags struct {
	dir, requirements, budget, shard, out, corpus string
	workers, jobs                                 int
	merge                                         bool
}

// runExplore searches the fuzz requirements for counterexamples, or merges the
// parts of a search that ran as shards.
func runExplore(ctx context.Context, args []string, streams Streams) int {
	errOut := newPrinter(streams.Err)
	fs := flag.NewFlagSet("goharness explore", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	var f exploreFlags
	fs.StringVar(&f.dir, "dir", ".", "directory inside the module to search")
	fs.StringVar(&f.requirements, "requirements", "", "a `DIR` of requirements; default is the tree's own")
	fs.StringVar(&f.budget, "budget", DefaultExploreBudget, "generated inputs per property and seed, as a count or a duration")
	fs.IntVar(&f.workers, "workers", 4, "independent seeds each property is searched from")
	fs.StringVar(&f.shard, "shard", "", "take part `I/N` of the search, for running it on several machines")
	fs.StringVar(&f.out, "out", "", "write the goharness.exploration/v1 document to `FILE`")
	fs.StringVar(&f.corpus, "corpus", "", "write each counterexample below `DIR`, where its evaluator's package is")
	fs.BoolVar(&f.merge, "merge", false, "merge the exploration documents named as arguments instead of searching")
	fs.IntVar(&f.jobs, "jobs", 0, "evaluator processes to run at once; zero means half the CPUs")
	operands, ok := positionals(fs, args)
	if !ok {
		errOut.printf("\n%s", commandUsage("explore"))
		return ExitInconclusive
	}
	exploration, err := explore(ctx, f, operands)
	if err != nil {
		errOut.linef("goharness explore: %v", err)
		return ExitInconclusive
	}
	out := newPrinter(streams.Out)
	code := printExploration(out, exploration)
	if err := saveExploration(out, f, exploration); err != nil {
		errOut.linef("goharness explore: %v", err)
		return ExitInconclusive
	}
	return exitFor(out, code)
}

func explore(ctx context.Context, f exploreFlags, args []string) (verify.Exploration, error) {
	if f.merge {
		parts := make([]verify.Exploration, 0, len(args))
		for _, name := range args {
			part, err := readExploration(name)
			if err != nil {
				return verify.Exploration{}, err
			}
			parts = append(parts, part)
		}
		return verify.MergeExplorations(parts)
	}
	if len(args) != 0 {
		return verify.Exploration{}, errors.New("explore takes no arguments unless --merge is given")
	}
	budget, err := requirement.ParseBudget(f.budget)
	if err != nil {
		return verify.Exploration{}, fmt.Errorf("--budget: %w", err)
	}
	shard, err := parseShard(f.shard)
	if err != nil {
		return verify.Exploration{}, err
	}
	return verify.Explore(ctx, verify.ExploreOptions{
		Dir: f.dir, Requirements: f.requirements, Budget: budget, Workers: f.workers, Shard: shard, Limit: f.jobs,
	})
}

// parseShard reads "I/N" with I from one to N.
func parseShard(text string) (evaluate.Shard, error) {
	if text == "" {
		return evaluate.Shard{}, nil
	}
	index, count, ok := strings.Cut(text, "/")
	i, errIndex := strconv.Atoi(index)
	n, errCount := strconv.Atoi(count)
	if !ok || errIndex != nil || errCount != nil || i < 1 || i > n {
		return evaluate.Shard{}, fmt.Errorf("--shard %q must be I/N with I from 1 to N", text)
	}
	return evaluate.Shard{Index: i, Count: n}, nil
}

func readExploration(name string) (verify.Exploration, error) {
	data, err := readNamed(name)
	if err != nil {
		return verify.Exploration{}, fmt.Errorf("reading %s: %w", name, err)
	}
	var doc verify.Exploration
	if err := json.Unmarshal(data, &doc); err != nil {
		return verify.Exploration{}, fmt.Errorf("decoding %s: %w", name, err)
	}
	if doc.Schema != verify.ExplorationSchemaID {
		return verify.Exploration{}, fmt.Errorf("%s has schema %q, want %s", name, doc.Schema, verify.ExplorationSchemaID)
	}
	return doc, nil
}

// printExploration says what the search covered and found, and exits like a
// verification would on the same facts: 1 when an input breaks a requirement.
func printExploration(out *printer, exploration verify.Exploration) int {
	code := ExitAdmitted
	out.linef("explored %d requirement(s), shard(s) %s, budget %s per seed",
		len(exploration.Results), strings.Join(exploration.Shards, " "), exploration.Budget)
	for _, res := range exploration.Results {
		switch {
		case res.Input != nil:
			code = ExitRejected
			out.linef("COUNTEREXAMPLE %s  %s", res.Requirement, strings.Join(strings.Split(strings.TrimSpace(res.Input.Content), "\n")[1:], " "))
			for _, line := range res.Observed[:min(len(res.Observed), 2)] {
				out.linef("    observed: %s", line)
			}
		case res.Replay != string(evaluate.Passed):
			if code == ExitAdmitted {
				code = ExitInconclusive
			}
			out.linef("NOT SEARCHED   %s  its recorded inputs do not pass (%s); verify reports why", res.Requirement, res.Replay)
		default:
			out.linef("nothing found  %s  %d generated input(s) from %d seed(s)%s",
				res.Requirement, res.Executions, len(res.Seeds), incompleteNote(res.Incomplete))
		}
	}
	out.linef("a search that finds nothing has shown nothing beyond the inputs it ran")
	return code
}

func incompleteNote(incomplete bool) string {
	if incomplete {
		return ", stopped by its time bound before the budget was spent"
	}
	return ""
}

func saveExploration(out *printer, f exploreFlags, exploration verify.Exploration) error {
	if f.out != "" {
		encoded, err := json.Marshal(exploration, json.Deterministic(true), jsontext.Multiline(true), jsontext.WithIndent("  "))
		if err != nil {
			return fmt.Errorf("encoding the exploration: %w", err)
		}
		if err := os.WriteFile(f.out, append(encoded, '\n'), 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", f.out, err)
		}
	}
	if f.corpus == "" {
		return nil
	}
	written, err := verify.WriteCorpus(f.corpus, exploration)
	if err != nil {
		return err
	}
	for _, name := range written {
		out.linef("kept %s", name)
	}
	return nil
}
