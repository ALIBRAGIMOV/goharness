package verify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// Replay outcomes.
const (
	// ReplayReproduced means the recorded failure happened again on this tree.
	ReplayReproduced = "reproduced"
	// ReplayPasses means the evaluator now passes with the recorded input.
	ReplayPasses = "passes"
	// ReplayUnavailable means the failure could not be run again as recorded.
	ReplayUnavailable = "unavailable"
)

// ReplayOptions names the tree to replay on and the failures to replay.
type ReplayOptions struct {
	Dir      string
	Failures []BehaviourFailure
	Logger   *slog.Logger
	Limit    int
}

// ReplayResult is what one recorded failure does on the current tree.
type ReplayResult struct {
	Requirement string
	Outcome     string
	Runs        int
	Failures    int
	Observed    []string
	// Detail says why a failure could not be replayed as recorded.
	Detail string
}

// Replay runs recorded failures again on the working tree: the same evaluator,
// from the same copy of its bundle, with the same input and the same bounds.
//
// It is the short loop of a repair. A verification answers for the whole
// change; this answers one question, whether the thing that was broken is
// still broken, in the time one evaluator takes. A bundle whose bytes moved
// since the failure was recorded is not replayed: the requirement is no longer
// the one that failed, and the honest answer to that is a new verification.
func Replay(ctx context.Context, opts ReplayOptions) (_ []ReplayResult, err error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	runner := tool.ExecRunner{}
	git := repo.ExecGit{Runner: runner}
	r, err := repo.Discover(ctx, git, opts.Dir)
	if err != nil {
		return nil, err
	}
	tree, err := os.OpenRoot(r.Root)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", r.Root, err)
	}
	defer func() { err = errors.Join(err, tree.Close()) }()
	scratch, err := os.MkdirTemp("", "goharness-replay-")
	if err != nil {
		return nil, fmt.Errorf("creating the replay scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()

	goVersion, versionErr := tool.ResolveGoVersion(ctx, runner, r.Root)
	if versionErr != nil {
		goVersion = tool.GoVersion()
	}
	session := &evaluate.Session{
		Runner: runner, Logger: logger, Scratch: scratch, GoVersion: goVersion, Limit: opts.Limit,
	}
	replay := replayer{
		git: git, repository: r, session: session,
		subject: evaluate.Subject{Label: "head", Root: r.Root, Files: tree.FS()},
	}
	defer func() { err = errors.Join(err, replay.close(ctx)) }()

	out := make([]ReplayResult, 0, len(opts.Failures))
	for _, failure := range opts.Failures {
		result, err := replay.one(ctx, failure)
		if err != nil {
			return nil, err
		}
		out = append(out, result)
	}
	return out, nil
}

// replayer holds what replays of one report share: the tree, the session, and
// the base revision's worktree once a failure has needed it.
type replayer struct {
	git        repo.Git
	repository repo.Repository
	session    *evaluate.Session
	subject    evaluate.Subject
	base       *repo.BaseWorktree
	baseRev    string
}

func (p *replayer) close(ctx context.Context) error {
	if p.base == nil {
		return nil
	}
	return p.base.Remove(ctx)
}

// baseRoot materialises the base revision once and returns the module's root
// inside it. A failure recorded without a base revision has none.
func (p *replayer) baseRoot(ctx context.Context, revision string) (string, error) {
	if revision == "" || !p.repository.HasGit {
		return "", nil
	}
	if p.base != nil && p.baseRev != revision {
		return "", fmt.Errorf("the report holds failures against two base revisions (%s and %s); replay them one report at a time",
			p.baseRev, revision)
	}
	if p.base == nil {
		wt, err := repo.AddBaseWorktree(ctx, p.git, p.repository.Root, revision)
		if err != nil {
			return "", err
		}
		p.base, p.baseRev = wt, revision
	}
	return filepath.Join(p.base.Dir, filepath.FromSlash(p.repository.ModulePrefix)), nil
}

func (p *replayer) one(ctx context.Context, failure BehaviourFailure) (ReplayResult, error) {
	result := ReplayResult{Requirement: failure.Requirement, Outcome: ReplayUnavailable}
	baseRoot, bundle, req, unavailable := p.recorded(ctx, failure)
	if unavailable != "" {
		result.Detail = unavailable
		return result, nil
	}
	effort := evaluate.Effort{Repeats: failure.Bounds.Repeats, Race: failure.Toolchain.Race}
	if input := failure.Input; input != nil {
		effort.Recorded = map[string][]evaluate.Input{
			req.ID: {{Name: path.Base(input.File), Content: input.Content}},
		}
	}
	subject := p.subject
	subject.BaselineRoot = baseRoot
	outcomes, err := p.session.Evaluate(ctx, bundle, []requirement.Requirement{req}, subject, effort)
	if err != nil {
		return ReplayResult{}, err
	}
	got := outcomes[0]
	result.Runs, result.Failures, result.Observed = got.Runs, got.Failures, got.Observed
	switch got.State {
	case evaluate.Passed:
		result.Outcome = ReplayPasses
	case evaluate.Failed, evaluate.Intermittent:
		result.Outcome = ReplayReproduced
	default:
		result.Detail = strings.TrimSpace(string(got.State) + ": " + firstLine(got.Detail))
	}
	return result, nil
}

// recorded finds what a failure was recorded against: the base revision's
// tree, the bundle, and the requirement in it. unavailable says, in words for
// the reader, why the failure cannot be replayed as recorded; it is an answer
// about the failure and not a fault of the replay.
func (p *replayer) recorded(
	ctx context.Context, failure BehaviourFailure,
) (baseRoot string, bundle requirement.Bundle, req requirement.Requirement, unavailable string) {
	baseRoot, err := p.baseRoot(ctx, failure.Base.Revision)
	if err != nil {
		return "", requirement.Bundle{}, requirement.Requirement{}, err.Error()
	}
	bundle, err = p.bundle(failure, baseRoot)
	if err != nil {
		return "", requirement.Bundle{}, requirement.Requirement{}, err.Error()
	}
	if digest := bundle.Digest(); digest != failure.Provenance.BundleDigest {
		return "", requirement.Bundle{}, requirement.Requirement{},
			"the requirement bundle at " + failure.Provenance.Location + " is " + digest +
				", and the failure was recorded against " + failure.Provenance.BundleDigest +
				"; the requirement changed, so verify again instead"
	}
	req, known := bundle.Lookup(failure.Requirement)
	if !known {
		return "", requirement.Bundle{}, requirement.Requirement{}, "the bundle no longer states " + failure.Requirement
	}
	return baseRoot, bundle, req, ""
}

// bundle reads the copy of the requirements a failure was judged by: a
// directory outside the tree, the base revision's committed copy, or the
// working tree's.
func (p *replayer) bundle(failure BehaviourFailure, baseRoot string) (requirement.Bundle, error) {
	switch failure.Provenance.Protection {
	case ProtectionHeldOut:
		return loadHeldOut(failure.Provenance.Location)
	case ProtectionBase:
		if baseRoot == "" {
			return requirement.Bundle{}, errors.New("the failure was judged by the base revision's requirements, " +
				"and this tree has no such revision to read them from")
		}
		return loadHeldOut(filepath.Join(baseRoot, filepath.FromSlash(requirement.Dir)))
	default:
		return loadHeldOut(filepath.Join(p.repository.Root, filepath.FromSlash(requirement.Dir)))
	}
}
