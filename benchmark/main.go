// Command benchmark measures what different gates conclude about known changes
// to public Go repositories, and what the conclusion cost.
//
// A case is a base revision of a public repository, several candidate changes
// on top of it, and held-out tests that say which candidates are right. Three
// arms judge each candidate: the project's own build, vet and tests; an earlier
// release of goharness; and this build of goharness given a bundle of
// requirements. The held-out tests score the arms and are shown to none of
// them.
//
// The same directory holds what a study with participants needs: a runner for
// one attempt by an agent or a person, the record it writes, the summary of
// many records, and a counterbalanced plan. No result of such a study ships
// here; the tools exist so that one can be run.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const usage = `usage: go run ./benchmark <command> [flags]

  run        judge every candidate of every case with every arm, then score
  attempt    run one participant's command on one task under one arm, and
             record the attempt as a goharness.trial/v1 JSON line
  submit     inside an attempt: submit the tree to the arm's gate
  trials     summarise attempt records (one goharness.trial/v1 JSON per line)
  crossover  print a counterbalanced plan for a study with participants

Run "go run ./benchmark <command> -h" for a command's flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// lines writes formatted lines and keeps the first error, so that a command
// reports a stream it could not write to instead of pretending it did.
type lines struct {
	w   io.Writer
	err error
}

func (l *lines) printf(format string, args ...any) {
	if l.err != nil {
		return
	}
	_, l.err = fmt.Fprintf(l.w, format, args...)
}

func dispatch(ctx context.Context, args []string, out, errOut io.Writer) int {
	diagnostics := &lines{w: errOut}
	if len(args) == 0 {
		diagnostics.printf("%s", usage)
		return 2
	}
	var err error
	switch args[0] {
	case "run":
		err = runCommand(ctx, args[1:], out, diagnostics)
	case "attempt":
		err = attemptCommand(ctx, args[1:], out, diagnostics)
	case "submit":
		// The exit status is the gate's, because the participant reads it.
		code, submitErr := submitCommand(ctx, out, errOut)
		if submitErr != nil {
			diagnostics.printf("benchmark submit: %v\n", submitErr)
		}
		return code
	case "trials":
		err = trialsCommand(args[1:], out, errOut)
	case "crossover":
		err = crossoverCommand(args[1:], out, errOut)
	default:
		diagnostics.printf("%s", usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		diagnostics.printf("benchmark %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func runCommand(ctx context.Context, args []string, out io.Writer, diagnostics *lines) error {
	fs := flag.NewFlagSet("benchmark run", flag.ContinueOnError)
	fs.SetOutput(diagnostics.w)
	casesDir := fs.String("cases", "benchmark/testdata/cases", "directory of cases")
	work := fs.String("work", "", "directory for clones, trees and reports (default: a temporary one)")
	outDir := fs.String("out", "", "directory to write results.json and results.md into")
	baselineRef := fs.String("baseline", "v0.12.0", "revision of this repository to build the control gate from; empty skips the arm")
	depths := fs.String("depths", "standard", "comma-separated depths to run this build at")
	only := fs.String("only", "", "run the one case with this name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cases, err := loadCases(*casesDir)
	if err != nil {
		return err
	}
	if *work == "" {
		if *work, err = os.MkdirTemp("", "goharness-benchmark-"); err != nil {
			return fmt.Errorf("creating the work directory: %w", err)
		}
	}
	workDir, err := filepath.Abs(*work)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", *work, err)
	}
	r := &runner{
		work: workDir, depths: strings.Split(*depths, ","), env: environment(),
		progress: func(format string, args ...any) { diagnostics.printf(format+"\n", args...) },
	}
	gates, err := r.buildGates(ctx, *baselineRef)
	if err != nil {
		return err
	}
	report := benchReport{Schema: schemaID, Gates: gates, Go: runtime.Version()}
	for _, c := range cases {
		if *only != "" && c.Name != *only {
			continue
		}
		repo, err := r.prepare(ctx, c)
		if err != nil {
			return err
		}
		for _, cand := range c.Candidates {
			result, err := r.candidate(ctx, repo, c, cand)
			if err != nil {
				return err
			}
			report.Results = append(report.Results, result)
		}
	}
	report.Scores, report.Invalid = tally(report.Results)
	if err := writeMarkdown(out, report); err != nil {
		return err
	}
	if *outDir == "" {
		return nil
	}
	return writeResults(*outDir, report)
}

// environment is what every arm runs with: the caller's, with the linter this
// repository pins named explicitly when it is present, so that both gates find
// the same one whatever their own search would have picked.
func environment() []string {
	const linterVariable = "GOHARNESS_GOLANGCI_LINT="
	env := os.Environ()
	// The variable is passed on to the gates and never acted on here, so it is
	// looked for in the list that is handed to them.
	if slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, linterVariable) }) {
		return env
	}
	if linter, err := filepath.Abs(filepath.Join(".tools", "golangci-lint")); err == nil {
		if _, statErr := os.Stat(linter); statErr == nil {
			env = append(env, linterVariable+linter)
		}
	}
	return env
}

// buildGates compiles this tree's gate and, from a temporary worktree of an
// earlier revision, the control. It has to be run from this repository's root.
func (r *runner) buildGates(ctx context.Context, baselineRef string) (map[string]string, error) {
	bin := filepath.Join(r.work, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		return nil, fmt.Errorf("creating the gate directory: %w", err)
	}
	r.current = filepath.Join(bin, "goharness-current")
	if _, err := must(ctx, ".", r.env, "go", "build", "-o", r.current, "./cmd/goharness"); err != nil {
		return nil, err
	}
	gates := map[string]string{armCurrent: "this tree"}
	if baselineRef == "" {
		return gates, nil
	}
	src := filepath.Join(r.work, "baseline-src")
	if _, err := must(ctx, ".", r.env, "git", "worktree", "add", "--quiet", "--force", "--detach", src, baselineRef); err != nil {
		return nil, err
	}
	r.baseline = filepath.Join(bin, "goharness-baseline")
	_, buildErr := must(ctx, src, r.env, "go", "build", "-o", r.baseline, "./cmd/goharness")
	_, removeErr := must(ctx, ".", r.env, "git", "worktree", "remove", "--force", src)
	if err := errors.Join(buildErr, removeErr); err != nil {
		return nil, err
	}
	gates[armBaseline] = baselineRef
	return gates, nil
}

func writeResults(dir string, report benchReport) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	encoded, err := json.Marshal(report, json.Deterministic(true), jsontext.Multiline(true), jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("encoding the results: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "results.json"), append(encoded, '\n'), 0o600); err != nil {
		return fmt.Errorf("writing the results: %w", err)
	}
	var table strings.Builder
	if err := writeMarkdown(&table, report); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "results.md"), []byte(table.String()), 0o600); err != nil {
		return fmt.Errorf("writing the results table: %w", err)
	}
	return nil
}

func trialsCommand(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("benchmark trials", flag.ContinueOnError)
	fs.SetOutput(errOut)
	control := fs.String("control", "project-ci", "the arm every other arm is compared against")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("name one file of trial records")
	}
	trials, err := readTrials(fs.Arg(0))
	if err != nil {
		return err
	}
	return writeTrialSummary(out, trials, *control)
}

func readTrials(name string) ([]trialRecord, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("opening the trial records: %w", err)
	}
	var trials []trialRecord
	dec := jsontext.NewDecoder(file)
	for {
		var t trialRecord
		if err := json.UnmarshalDecode(dec, &t); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, errors.Join(fmt.Errorf("decoding a trial record: %w", err), file.Close())
		}
		if t.Schema != trialSchemaID {
			return nil, errors.Join(fmt.Errorf("a record has schema %q, want %s", t.Schema, trialSchemaID), file.Close())
		}
		trials = append(trials, t)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("closing the trial records: %w", err)
	}
	sortTrials(trials)
	return trials, nil
}

func crossoverCommand(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("benchmark crossover", flag.ContinueOnError)
	fs.SetOutput(errOut)
	participants := fs.Int("participants", 8, "how many people take part")
	tasks := fs.String("tasks", "", "comma-separated task names")
	arms := fs.String("arms", "normal-review,written-properties,goharness-report", "comma-separated arms")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tasks == "" || *participants <= 0 {
		return errors.New("name the tasks and a positive number of participants")
	}
	plan := crossover(*participants, strings.Split(*tasks, ","), strings.Split(*arms, ","))
	table := &lines{w: out}
	table.printf("| participant | position | task | arm |\n|---|---|---|---|\n")
	for _, a := range plan {
		table.printf("| %d | %d | %s | %s |\n", a.Participant, a.Position, a.Task, a.Arm)
	}
	if table.err != nil {
		return fmt.Errorf("writing the plan: %w", table.err)
	}
	return nil
}
