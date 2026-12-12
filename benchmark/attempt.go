package main

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Environment a participant's command is given. It holds no path into the
// case directory, which is where the held-out tests are.
const (
	// envTask names a file holding the task as the participant is given it.
	envTask = "BENCH_TASK"
	// envArm names the arm the attempt is made under.
	envArm = "BENCH_ARM"
	// envBin names this program. `"$BENCH_BIN" submit`, run in the tree,
	// submits the tree to the arm's gate and prints what the gate said.
	envBin = "BENCH_BIN"
	// envAttempt names the directory an attempt's bookkeeping is kept in.
	envAttempt = "BENCH_ATTEMPT"
)

// attemptControl is what the submit command needs to know about the attempt it
// belongs to. It is kept beside the tree and never in it, so it is not part of
// what the participant changes.
type attemptControl struct {
	Arm  string `json:"arm"`
	Tree string `json:"tree"`
	Base string `json:"base"`
	// Gate is the goharness binary of a gated arm, empty for the project's own
	// commands.
	Gate string `json:"gate,omitempty"`
	// Requirements is the copy of the case's bundle the gate is handed. It is
	// a copy so that an edit to it during the attempt changes nothing the
	// attempt is scored by.
	Requirements string    `json:"requirements,omitempty"`
	Depth        string    `json:"depth,omitempty"`
	Started      time.Time `json:"started"`
}

// submission is one run of the arm's gate that a participant asked for.
type submission struct {
	// Seconds is the time since the attempt began.
	Seconds float64 `json:"seconds"`
	Exit    int     `json:"exit"`
	// Patch is the tree as it was submitted, as a diff against the base.
	Patch string `json:"patch"`
}

// participantGrace is how long a participant's output is waited for after the
// participant has ended or been stopped, unless a runner says otherwise.
const participantGrace = 10 * time.Second

const (
	controlFile     = "control.json"
	submissionsFile = "submissions.jsonl"
	usageFile       = "usage.json"
)

// attemptOptions is one attempt as the command line states it.
type attemptOptions struct {
	cases, name, arm, depth, participant string
	work, records, baseline              string
	number                               int
	limit                                time.Duration
	command                              []string
}

func parseAttempt(args []string, errOut io.Writer) (attemptOptions, error) {
	var o attemptOptions
	flags := flag.NewFlagSet("benchmark attempt", flag.ContinueOnError)
	flags.SetOutput(errOut)
	flags.StringVar(&o.cases, "cases", "benchmark/testdata/cases", "directory of cases")
	flags.StringVar(&o.name, "case", "", "the case whose task is attempted")
	flags.StringVar(&o.arm, "arm", armCI, "the arm: "+armCI+", "+armBaseline+" or "+armCurrent)
	flags.StringVar(&o.depth, "depth", "standard", "depth the current gate runs at")
	flags.IntVar(&o.number, "attempt", 1, "the number of this attempt at this task under this arm")
	flags.StringVar(&o.participant, "participant", "", "a label for who or what makes the attempt")
	flags.StringVar(&o.work, "work", "", "directory for clones, trees and bookkeeping (default: a temporary one)")
	flags.StringVar(&o.records, "records", "", "file to append the goharness.trial/v1 record to")
	flags.StringVar(&o.baseline, "baseline", "v0.12.0", "revision of this repository the control gate is built from")
	flags.DurationVar(&o.limit, "limit", 30*time.Minute, "how long the participant's command may run")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	o.command = flags.Args()
	switch {
	case o.name == "":
		return o, errors.New("name the case with --case")
	case len(o.command) == 0:
		return o, errors.New("give the participant's command after the flags: attempt --case NAME -- COMMAND [ARG...]")
	case !slices.Contains([]string{armCI, armBaseline, armCurrent}, o.arm):
		return o, fmt.Errorf("unknown arm %q", o.arm)
	}
	return o, nil
}

// attemptCommand runs one participant's command against one task under one arm
// and records what came of it.
//
// The participant is a command: an agent's command line, or a shell a person
// works in. It starts in a tree at the case's base revision and is told the
// task and how to submit the tree to the arm's gate. What it reports about
// itself is its exit status, which is its claim to be finished. Everything
// else in the record is measured from outside: the submissions, their times,
// and whether the held-out tests pass on the tree it left and on the first
// tree it submitted.
func attemptCommand(ctx context.Context, args []string, out io.Writer, diagnostics *lines) error {
	o, err := parseAttempt(args, diagnostics.w)
	if err != nil {
		return err
	}
	cases, err := loadCases(o.cases)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(cases, func(c benchCase) bool { return c.Name == o.name })
	if at < 0 {
		return fmt.Errorf("no case named %s in %s", o.name, o.cases)
	}
	c := cases[at]
	if c.Task == "" {
		return fmt.Errorf("case %s states no task, so there is nothing to attempt", c.Name)
	}
	if o.work == "" {
		if o.work, err = os.MkdirTemp("", "goharness-benchmark-"); err != nil {
			return fmt.Errorf("creating the work directory: %w", err)
		}
	}
	work, err := filepath.Abs(o.work)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", o.work, err)
	}
	r := &runner{
		work: work, env: environment(),
		progress: func(format string, args ...any) { diagnostics.printf(format+"\n", args...) },
	}
	if o.arm != armCI {
		ref := ""
		if o.arm == armBaseline {
			ref = o.baseline
		}
		if _, err := r.buildGates(ctx, ref); err != nil {
			return err
		}
	}
	record, err := r.attempt(ctx, c, o)
	if err != nil {
		return err
	}
	line, err := json.Marshal(record, json.Deterministic(true))
	if err != nil {
		return fmt.Errorf("encoding the record: %w", err)
	}
	if _, err := fmt.Fprintf(out, "%s\n", line); err != nil {
		return err
	}
	if o.records == "" {
		return nil
	}
	return inDirectory(filepath.Dir(o.records), func(dir *os.Root) error {
		return appendLine(dir, filepath.Base(o.records), line)
	})
}

// inDirectory runs body with a directory opened as a boundary: a name read or
// written through it reaches a file of that directory and nothing else.
func inDirectory(dir string, body func(*os.Root) error) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return body(root)
}

// attempt is one attempt from a prepared runner: the tree, the participant,
// and the judgement afterwards.
func (r *runner) attempt(ctx context.Context, c benchCase, o attemptOptions) (trialRecord, error) {
	record := trialRecord{Schema: trialSchemaID, Task: c.Name, Arm: o.arm, Attempt: o.number, Participant: o.participant}
	label := o.arm + "-" + strconv.Itoa(o.number)
	repo, err := r.prepare(ctx, c)
	if err != nil {
		return record, err
	}
	tree, err := r.treeAt(ctx, repo, c, "attempt-"+label, c.Base, "")
	if err != nil {
		return record, err
	}
	control, err := r.openAttempt(c, o, label, tree)
	if err != nil {
		return record, err
	}
	self, err := os.Executable()
	if err != nil {
		return record, fmt.Errorf("finding this program: %w", err)
	}
	if r.self != "" {
		self = r.self
	}
	env := append(slices.Clone(r.env),
		envTask+"="+filepath.Join(control, "task.txt"), envArm+"="+o.arm, envBin+"="+self, envAttempt+"="+control)

	r.progress("%s under %s, attempt %d: %s", c.Name, o.arm, o.number, strings.Join(o.command, " "))
	limited, cancel := context.WithTimeout(ctx, o.limit)
	res, runErr := runWithin(limited, cmp.Or(r.grace, participantGrace), tree, env, o.command[0], o.command[1:]...)
	outOfTime := errors.Is(limited.Err(), context.DeadlineExceeded)
	cancel()
	if runErr != nil && !outOfTime {
		return record, runErr
	}
	record.WallSeconds = res.wall.Seconds()
	// Leaving with status zero inside the limit is the participant's claim to
	// be finished. It is recorded as a claim and scored by nothing.
	record.Declared = res.exit == 0 && !outOfTime
	if err := errors.Join(
		os.WriteFile(filepath.Join(control, "participant.out"), []byte(res.stdout), 0o600),
		os.WriteFile(filepath.Join(control, "participant.err"), []byte(res.stderr), 0o600),
	); err != nil {
		return record, fmt.Errorf("keeping the participant's output: %w", err)
	}

	final := filepath.Join(control, "final.patch")
	if err := snapshot(ctx, tree, c.Base, final); err != nil {
		return record, err
	}
	var submissions []submission
	err = inDirectory(control, func(dir *os.Root) (err error) {
		record.Tokens = readUsage(dir)
		submissions, err = readSubmissions(dir)
		return err
	})
	if err != nil {
		return record, err
	}
	record.Reruns = max(0, len(submissions)-1)
	for _, s := range submissions {
		if s.Exit != 0 && record.SecondsToFailure == 0 {
			record.SecondsToFailure = s.Seconds
		}
		if s.Exit == 0 && record.SecondsToAccepted == 0 {
			record.SecondsToAccepted = s.Seconds
		}
	}
	if record.Correct, err = r.heldOutPasses(ctx, repo, c, "judge-"+label, final); err != nil {
		return record, err
	}
	if len(submissions) > 0 {
		record.FirstCorrect, err = r.heldOutPasses(ctx, repo, c, "first-"+label, submissions[0].Patch)
	}
	return record, err
}

// openAttempt creates the attempt's bookkeeping directory, fresh, with the task
// and what the submit command reads.
func (r *runner) openAttempt(c benchCase, o attemptOptions, label, tree string) (string, error) {
	control := filepath.Join(r.work, "attempts", c.Name, label)
	if err := os.RemoveAll(control); err != nil {
		return "", fmt.Errorf("clearing %s: %w", control, err)
	}
	if err := os.MkdirAll(control, 0o750); err != nil {
		return "", fmt.Errorf("creating %s: %w", control, err)
	}
	if err := os.WriteFile(filepath.Join(control, "task.txt"), []byte(c.Task+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("writing the task: %w", err)
	}
	state := attemptControl{Arm: o.arm, Tree: tree, Base: c.Base, Started: time.Now()}
	switch o.arm {
	case armBaseline:
		state.Gate = r.baseline
	case armCurrent:
		state.Gate, state.Depth = r.current, o.depth
		if c.Requirements != "" {
			state.Requirements = filepath.Join(control, "requirements")
			if err := os.CopyFS(state.Requirements, os.DirFS(c.path(c.Requirements))); err != nil {
				return "", fmt.Errorf("copying the requirements: %w", err)
			}
		}
	}
	data, err := json.Marshal(state, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("encoding the attempt: %w", err)
	}
	if err := os.WriteFile(filepath.Join(control, controlFile), data, 0o600); err != nil {
		return "", fmt.Errorf("writing the attempt: %w", err)
	}
	return control, nil
}

// heldOutPasses applies a submitted tree to a fresh copy of the base revision
// and asks the held-out tests about it. The participant's own tree is never the
// one judged: the held-out tests are written into the tree they run in.
func (r *runner) heldOutPasses(ctx context.Context, repo string, c benchCase, name, patch string) (bool, error) {
	tree, err := r.treeAt(ctx, repo, c, name, c.Base, patch)
	if err != nil {
		return false, err
	}
	truth, err := r.truth(ctx, repo, tree, c)
	if err != nil {
		return false, err
	}
	return !truth.Defective, r.dropTree(ctx, repo, tree)
}

// snapshot writes the tree's difference from the base revision to a file:
// every tracked and untracked file that is not ignored, committed or not. It
// goes through an index of its own, so the participant's index is as they left
// it.
func snapshot(ctx context.Context, tree, base, file string) error {
	index := file + ".index"
	env := append(os.Environ(), "GIT_INDEX_FILE="+index)
	if _, err := must(ctx, tree, env, "git", "add", "-A"); err != nil {
		return err
	}
	diff, err := must(ctx, tree, env, "git", "diff", "--cached", "--binary", base)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(diff), 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", file, err)
	}
	if err := os.Remove(index); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing the snapshot's index: %w", err)
	}
	return nil
}

func readSubmissions(control *os.Root) ([]submission, error) {
	data, err := control.ReadFile(submissionsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the submissions: %w", err)
	}
	var out []submission
	for line := range strings.Lines(string(data)) {
		var s submission
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("decoding a submission: %w", err)
		}
		out = append(out, s)
	}
	return out, nil
}

// readUsage is the token count a participant's command may leave in its
// bookkeeping directory as {"tokens": N}. A participant that leaves none
// reports none; the count is the one figure here that is not measured from
// outside.
func readUsage(control *os.Root) int64 {
	data, err := control.ReadFile(usageFile)
	if err != nil {
		return 0
	}
	var usage struct {
		Tokens int64 `json:"tokens"`
	}
	if err := json.Unmarshal(data, &usage); err != nil {
		return 0
	}
	return usage.Tokens
}

func appendLine(dir *os.Root, name string, line []byte) (err error) {
	f, err := dir.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("opening %s: %w", name, err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}

// submitCommand is what a participant runs to ask the arm's gate about the
// tree. It records the tree and the answer, prints what the gate printed, and
// exits as the gate did.
func submitCommand(ctx context.Context, out, errOut io.Writer) (code int, err error) {
	control := os.Getenv(envAttempt)
	if control == "" {
		return 2, errors.New(envAttempt + " is not set: submit is run from inside an attempt")
	}
	code = 2
	err = inDirectory(control, func(dir *os.Root) error {
		data, err := dir.ReadFile(controlFile)
		if err != nil {
			return fmt.Errorf("reading the attempt: %w", err)
		}
		var state attemptControl
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("decoding the attempt: %w", err)
		}
		earlier, err := readSubmissions(dir)
		if err != nil {
			return err
		}
		s := submission{Patch: filepath.Join(dir.Name(), "submission-"+strconv.Itoa(len(earlier)+1)+".patch")}
		if err := snapshot(ctx, state.Tree, state.Base, s.Patch); err != nil {
			return err
		}
		s.Seconds = time.Since(state.Started).Seconds()
		if s.Exit, err = state.submit(ctx, out, errOut); err != nil {
			return err
		}
		line, err := json.Marshal(s, json.Deterministic(true))
		if err != nil {
			return fmt.Errorf("encoding the submission: %w", err)
		}
		code = s.Exit
		return appendLine(dir, submissionsFile, line)
	})
	return code, err
}

// submit runs the arm's gate on the attempt's tree and passes on what it said.
func (a attemptControl) submit(ctx context.Context, out, errOut io.Writer) (int, error) {
	commands := [][]string{{"go", "build", "./..."}, {"go", "vet", "./..."}, {"go", "test", "-count=1", "./..."}}
	if a.Gate != "" {
		gate := []string{a.Gate, "verify", "--agent", "--base", a.Base, "--no-cache", "--timeout", "0"}
		if a.Depth != "" {
			gate = append(gate, "--depth", a.Depth)
		}
		if a.Requirements != "" {
			gate = append(gate, "--requirements", a.Requirements)
		}
		commands = [][]string{gate}
	}
	for _, command := range commands {
		res, err := run(ctx, a.Tree, environment(), command[0], command[1:]...)
		if err != nil {
			return 0, err
		}
		if _, err := io.WriteString(out, res.stdout); err != nil {
			return 0, err
		}
		if _, err := io.WriteString(errOut, res.stderr); err != nil {
			return 0, err
		}
		if res.exit != 0 {
			return res.exit, nil
		}
	}
	return 0, nil
}
