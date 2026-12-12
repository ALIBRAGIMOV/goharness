package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Arms. Each is one way of deciding whether a change may be accepted.
const (
	// armCI is what the project itself runs: build, vet and its own tests.
	armCI = "project-ci"
	// armBaseline is an earlier release of the gate, as the control.
	armBaseline = "goharness-baseline"
	// armCurrent is this build of the gate, given the case's requirements.
	armCurrent = "goharness-current"
)

// Outcomes an arm can come to.
const (
	outcomeAdmitted     = "ADMITTED"
	outcomeRejected     = "REJECTED"
	outcomeInconclusive = "INCONCLUSIVE"
)

// armResult is what one arm concluded about one candidate and what it cost.
type armResult struct {
	Arm     string `json:"arm"`
	Outcome string `json:"outcome"`
	// Reason is the arm's own first line about its outcome.
	Reason string `json:"reason"`
	WallMs int64  `json:"wallMs"`
	// CPUMs is user plus system time of the arm's process tree: the compute it
	// consumed, as against the time a person waited.
	CPUMs int64 `json:"cpuMs"`
	// Requirements counts the protected requirements by status, for the arm
	// that carries them.
	Requirements map[string]int `json:"requirements,omitempty"`
	// Failures and Reproduced count the behavioural failures the arm recorded
	// and how many of them its own replay command showed again.
	Failures   int `json:"failures"`
	Reproduced int `json:"reproduced"`
}

// truthResult is the held-out judgement of one candidate.
type truthResult struct {
	// Defective says a held-out test failed in at least one of its runs.
	Defective bool   `json:"defective"`
	Detail    string `json:"detail"`
}

// candidateResult is everything measured for one candidate of one case.
type candidateResult struct {
	Case      string `json:"case"`
	Class     string `json:"class"`
	Candidate string `json:"candidate"`
	// Labelled is what the case file says; Truth is what the held-out tests
	// showed. A disagreement invalidates the case rather than the gates.
	Labelled bool        `json:"labelledDefective"`
	Truth    truthResult `json:"truth"`
	Valid    bool        `json:"valid"`
	Arms     []armResult `json:"arms"`
}

// runner holds what a benchmark run shares across cases.
type runner struct {
	work     string
	baseline string
	current  string
	depths   []string
	env      []string
	progress func(format string, args ...any)
	// self is the program a participant runs to submit; empty means this one.
	// A test sets it, because the program a test runs in is not this command.
	self string
	// grace is how long a participant's output is waited for after the
	// participant has ended or been stopped; zero means participantGrace.
	grace time.Duration
}

// measured is one finished process.
type measured struct {
	exit   int
	wall   time.Duration
	cpu    time.Duration
	stdout string
	stderr string
}

// run executes one command and measures it. A non-zero exit is a result; an
// error means the command could not be run at all.
func run(ctx context.Context, dir string, env []string, name string, args ...string) (measured, error) {
	return runWithin(ctx, 0, dir, env, name, args...)
}

// runWithin is run for a command that may be stopped by its context and may
// have started processes of its own. Once the command has ended or been
// stopped, its output is waited for no longer than grace, so a child that
// outlives it and still holds its output cannot hold the benchmark too.
func runWithin(ctx context.Context, grace time.Duration, dir string, env []string, name string, args ...string) (measured, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = grace
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	started := time.Now()
	err := cmd.Run()
	out := measured{wall: time.Since(started), stdout: stdout.String(), stderr: stderr.String()}
	if state := cmd.ProcessState; state != nil {
		out.exit = state.ExitCode()
		out.cpu = state.UserTime() + state.SystemTime()
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		if _, exited := errors.AsType[*exec.ExitError](err); !exited {
			return out, fmt.Errorf("running %s %s: %w", name, strings.Join(args, " "), err)
		}
	}
	return out, nil
}

// must runs a command that has to succeed for the benchmark to mean anything.
func must(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	res, err := run(ctx, dir, env, name, args...)
	if err != nil {
		return "", err
	}
	if res.exit != 0 {
		return "", fmt.Errorf("%s %s exited %d: %s", name, strings.Join(args, " "), res.exit,
			strings.TrimSpace(res.stderr+res.stdout))
	}
	return res.stdout, nil
}

// prepare gives a case its repository: a bare clone kept between runs, holding
// every revision the case names.
func (r *runner) prepare(ctx context.Context, c benchCase) (string, error) {
	repo := filepath.Join(r.work, "repos", c.Name+".git")
	if _, err := os.Stat(repo); err != nil {
		if err := os.MkdirAll(filepath.Dir(repo), 0o750); err != nil {
			return "", fmt.Errorf("creating the repository cache: %w", err)
		}
		r.progress("cloning %s", c.Repository)
		if _, err := must(ctx, r.work, r.env, "git", "clone", "--quiet", "--bare", c.Repository, repo); err != nil {
			return "", err
		}
	}
	return repo, nil
}

// tree materialises one candidate as a detached worktree: the base revision
// with the candidate's patch applied and left uncommitted, or the candidate's
// own revision.
func (r *runner) tree(ctx context.Context, repo string, c benchCase, cand candidateChange) (string, error) {
	revision, patch := c.Base, ""
	if cand.Commit != "" {
		revision = cand.Commit
	}
	if cand.Patch != "" {
		patch = c.path(cand.Patch)
	}
	return r.treeAt(ctx, repo, c, cand.Name, revision, patch)
}

// treeAt is a detached worktree of one revision with a patch file applied and
// left uncommitted. An empty patch, or none, leaves the revision as it is.
func (r *runner) treeAt(ctx context.Context, repo string, c benchCase, name, revision, patch string) (string, error) {
	dir := filepath.Join(r.work, "trees", c.Name, name)
	if err := r.dropTree(ctx, repo, dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return "", fmt.Errorf("creating the tree directory: %w", err)
	}
	if _, err := must(ctx, repo, r.env, "git", "worktree", "add", "--quiet", "--detach", dir, revision); err != nil {
		return "", err
	}
	if patch == "" {
		return dir, nil
	}
	if info, err := os.Stat(patch); err != nil {
		return "", fmt.Errorf("looking at %s: %w", patch, err)
	} else if info.Size() == 0 {
		return dir, nil
	}
	if _, err := must(ctx, dir, r.env, "git", "apply", "--whitespace=nowarn", patch); err != nil {
		return "", fmt.Errorf("applying %s: %w", patch, err)
	}
	return dir, nil
}

func (r *runner) dropTree(ctx context.Context, repo, dir string) error {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("looking at %s: %w", dir, err)
	}
	// The worktree may be one git no longer knows; removing the directory and
	// pruning covers both that and the ordinary case.
	if _, err := run(ctx, repo, r.env, "git", "worktree", "remove", "--force", dir); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("removing %s: %w", dir, err)
	}
	_, err := run(ctx, repo, r.env, "git", "worktree", "prune")
	return err
}

// candidate runs every arm against one candidate and then asks the truth.
func (r *runner) candidate(ctx context.Context, repo string, c benchCase, cand candidateChange) (candidateResult, error) {
	out := candidateResult{Case: c.Name, Class: c.Class, Candidate: cand.Name, Labelled: cand.Defective}
	dir, err := r.tree(ctx, repo, c, cand)
	if err != nil {
		return out, err
	}
	r.progress("%s/%s: %s", c.Name, cand.Name, armCI)
	ci, err := r.projectCI(ctx, dir)
	if err != nil {
		return out, err
	}
	out.Arms = append(out.Arms, ci)
	if r.baseline != "" {
		r.progress("%s/%s: %s", c.Name, cand.Name, armBaseline)
		arm, err := r.gate(ctx, armBaseline, r.baseline, dir, c, nil)
		if err != nil {
			return out, err
		}
		out.Arms = append(out.Arms, arm)
	}
	for _, depth := range r.depths {
		name := armCurrent + "/" + depth
		r.progress("%s/%s: %s", c.Name, cand.Name, name)
		extra := []string{"--depth", depth}
		if c.Requirements != "" {
			extra = append(extra, "--requirements", c.path(c.Requirements))
		}
		arm, err := r.gate(ctx, name, r.current, dir, c, extra)
		if err != nil {
			return out, err
		}
		out.Arms = append(out.Arms, arm)
	}
	// The truth goes last because it writes the held-out tests into the tree,
	// and no arm may see a tree that holds them.
	out.Truth, err = r.truth(ctx, repo, dir, c)
	if err != nil {
		return out, err
	}
	out.Valid = out.Truth.Defective == cand.Defective
	return out, nil
}

// projectCI is the ordinary bar: the module builds, vets and passes its tests.
func (r *runner) projectCI(ctx context.Context, dir string) (armResult, error) {
	arm := armResult{Arm: armCI, Outcome: outcomeAdmitted, Reason: "build, vet and tests pass"}
	for _, step := range [][]string{{"build", "./..."}, {"vet", "./..."}, {"test", "-count=1", "./..."}} {
		res, err := run(ctx, dir, r.env, "go", step...)
		if err != nil {
			return arm, err
		}
		arm.WallMs += res.wall.Milliseconds()
		arm.CPUMs += res.cpu.Milliseconds()
		if res.exit != 0 {
			arm.Outcome = outcomeRejected
			arm.Reason = "go " + step[0] + " failed: " + firstLine(res.stderr+res.stdout)
			break
		}
	}
	return arm, nil
}

// gateReport is the part of a gate's JSON document the benchmark reads. An
// earlier release writes no behaviour section, and its absence reads as none.
type gateReport struct {
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason"`
	Behaviour struct {
		Requirements []struct {
			Status string `json:"status"`
		} `json:"requirements"`
		Failures []struct {
			Requirement string `json:"requirement"`
		} `json:"failures"`
	} `json:"behaviour"`
}

// gate runs one build of goharness on a candidate and, where it recorded
// behavioural failures, checks that its own replay command shows them again.
func (r *runner) gate(ctx context.Context, name, binary, dir string, c benchCase, extra []string) (armResult, error) {
	arm := armResult{Arm: name, Outcome: outcomeInconclusive}
	reportFile := filepath.Join(r.work, "reports", c.Name+"-"+filepath.Base(dir)+"-"+strings.ReplaceAll(name, "/", "-")+".json")
	if err := os.MkdirAll(filepath.Dir(reportFile), 0o750); err != nil {
		return arm, fmt.Errorf("creating the report directory: %w", err)
	}
	args := append([]string{"verify", "--base", c.Base, "--no-cache", "--quiet", "--timeout", "0", "--report", reportFile}, extra...)
	res, err := run(ctx, dir, r.env, binary, args...)
	if err != nil {
		return arm, err
	}
	arm.WallMs, arm.CPUMs = res.wall.Milliseconds(), res.cpu.Milliseconds()
	doc, unreadable := readGateReport(reportFile)
	if unreadable != "" {
		arm.Reason = unreadable + ": " + firstLine(res.stderr)
		return arm, nil
	}
	arm.Outcome, arm.Reason = doc.Verdict, doc.Reason
	if len(doc.Behaviour.Requirements) > 0 {
		arm.Requirements = map[string]int{}
		for _, req := range doc.Behaviour.Requirements {
			arm.Requirements[req.Status]++
		}
	}
	arm.Failures = len(doc.Behaviour.Failures)
	for _, failure := range doc.Behaviour.Failures {
		replay, err := run(ctx, dir, r.env, binary, "replay", "--requirement", failure.Requirement, reportFile)
		if err != nil {
			return arm, err
		}
		if replay.exit == 1 && strings.Contains(replay.stdout, "REPRODUCED") {
			arm.Reproduced++
		}
	}
	return arm, nil
}

// readGateReport reads a gate's document. A gate that left none, or one that
// cannot be read, is an arm without a verdict, and unreadable says which in
// words: that is a result of the benchmark and not a failure of it.
func readGateReport(file string) (doc gateReport, unreadable string) {
	data, err := os.ReadFile(file)
	if err != nil {
		return gateReport{}, "the gate wrote no report"
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return gateReport{}, "the gate's report could not be read (" + err.Error() + ")"
	}
	return doc, ""
}

// truth writes the held-out tests into the tree and runs them. A candidate is
// defective when any named test fails in any of its runs.
func (r *runner) truth(ctx context.Context, repo, dir string, c benchCase) (truthResult, error) {
	for _, file := range c.Truth.Files {
		var content []byte
		if c.Truth.From == "" {
			data, err := os.ReadFile(c.path(file))
			if err != nil {
				return truthResult{}, fmt.Errorf("reading the held-out test %s: %w", file, err)
			}
			content = data
		} else {
			shown, err := must(ctx, repo, r.env, "git", "show", c.Truth.From+":"+file)
			if err != nil {
				return truthResult{}, err
			}
			content = []byte(shown)
		}
		if err := placeInTree(dir, filepath.Join(filepath.FromSlash(c.Truth.Package), filepath.Base(file)), content); err != nil {
			return truthResult{}, fmt.Errorf("placing the held-out test %s: %w", file, err)
		}
	}
	repeats := max(1, c.Truth.Repeats)
	res, err := run(ctx, dir, r.env, "go", "test", "-vet=off", fmt.Sprintf("-count=%d", repeats),
		"-run", "^("+strings.Join(c.Truth.Tests, "|")+")$", "./"+c.Truth.Package)
	if err != nil {
		return truthResult{}, err
	}
	if res.exit == 0 {
		return truthResult{Detail: fmt.Sprintf("held-out tests passed %d of %d run(s)", repeats, repeats)}, nil
	}
	return truthResult{Defective: true, Detail: "held-out test failed: " + firstFailure(res.stdout)}, nil
}

// placeInTree writes a file below a candidate's tree through a boundary opened
// at the tree, so a path from a case file cannot land outside it.
func placeInTree(dir, rel string, content []byte) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return root.WriteFile(rel, content, 0o600)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// firstFailure is the first line a failing test logged, which names what it
// expected.
func firstFailure(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "_test.go:") {
			return trimmed
		}
	}
	return firstLine(output)
}
