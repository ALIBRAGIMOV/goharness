package verify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// CandidatesOptions names several candidate revisions and the requirements
// they are all judged by.
type CandidatesOptions struct {
	Dir string
	// Base is the revision every candidate is a change against.
	Base string
	// Requirements is a bundle directory; empty reads the bundle the base
	// revision commits.
	Requirements string
	Revisions    []string
	Behaviour    Behaviour
	Logger       *slog.Logger
	Limit        int
}

// CandidateOutcome is how one candidate did against the shared requirements.
type CandidateOutcome struct {
	Revision string `json:"revision"`
	// Commit is the revision resolved to a commit.
	Commit       string            `json:"commit"`
	Met          int               `json:"met"`
	Violated     int               `json:"violated"`
	Unverifiable int               `json:"unverifiable"`
	Requirements []CandidateResult `json:"requirements"`
}

// CandidateResult is one requirement's judgement of one candidate.
type CandidateResult struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Transition string   `json:"transition,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Observed   []string `json:"observed,omitempty"`
}

// Candidates judges several revisions against one copy of the requirements.
//
// It answers a narrower question than a verification does, on purpose: which
// of these attempts does what was required. Every candidate meets the same
// evaluators, built from the same bytes, and is compared with the same base
// revision, so the answers can be set side by side. The candidate that is
// chosen still has to be verified; nothing here looks at anything but the
// requirements.
func Candidates(ctx context.Context, opts CandidatesOptions) (_ []CandidateOutcome, err error) {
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
	if !r.HasGit {
		return nil, errors.New("candidates are revisions, and this directory is not in a git repository")
	}
	scratch, err := os.MkdirTemp("", "goharness-candidates-")
	if err != nil {
		return nil, fmt.Errorf("creating the scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()

	base, closeBase, err := revisionTree(ctx, git, r, opts.Base, "base")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, closeBase(ctx)) }()
	bundleDir := opts.Requirements
	if bundleDir == "" {
		bundleDir = filepath.Join(base.Root, filepath.FromSlash(requirement.Dir))
	}
	bundle, err := loadHeldOut(bundleDir)
	if err != nil {
		return nil, fmt.Errorf("reading the requirements: %w", err)
	}
	goVersion, versionErr := tool.ResolveGoVersion(ctx, runner, r.Root)
	if versionErr != nil {
		goVersion = tool.GoVersion()
	}
	session := &evaluate.Session{Runner: runner, Logger: logger, Scratch: scratch, GoVersion: goVersion, Limit: opts.Limit}
	e := opts.Behaviour.effort(ModeVerify)
	spend := evaluate.Effort{Repeats: e.repeats, Budget: e.budget, Workers: e.workers, Race: true}

	atBase := spend
	atBase.Explore = func(req requirement.Requirement) bool { return req.Change == requirement.ChangeFix }
	base.BaselineRoot = base.Root
	bases, err := session.Evaluate(ctx, bundle, bundle.Requirements, base, atBase)
	if err != nil {
		return nil, err
	}

	out := make([]CandidateOutcome, 0, len(opts.Revisions))
	for i, revision := range opts.Revisions {
		outcome, err := candidateOutcome(ctx, candidateInput{
			git: git, repository: r, session: session, bundle: bundle, bases: bases, spend: spend,
			revision: revision, label: "candidate-" + strconv.Itoa(i), baseRoot: base.Root,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, outcome)
	}
	return out, nil
}

type candidateInput struct {
	git        repo.Git
	repository repo.Repository
	session    *evaluate.Session
	bundle     requirement.Bundle
	bases      []evaluate.Outcome
	spend      evaluate.Effort
	revision   string
	label      string
	baseRoot   string
}

func candidateOutcome(ctx context.Context, in candidateInput) (_ CandidateOutcome, err error) {
	subject, closeTree, err := revisionTree(ctx, in.git, in.repository, in.revision, in.label)
	if err != nil {
		return CandidateOutcome{}, err
	}
	defer func() { err = errors.Join(err, closeTree(ctx)) }()
	subject.BaselineRoot = in.baseRoot
	commit, err := in.git.Run(ctx, in.repository.Root, "rev-parse", in.revision+"^{commit}")
	if err != nil {
		return CandidateOutcome{}, fmt.Errorf("resolving %s: %w", in.revision, err)
	}
	heads, err := in.session.Evaluate(ctx, in.bundle, in.bundle.Requirements, subject, in.spend)
	if err != nil {
		return CandidateOutcome{}, err
	}
	out := CandidateOutcome{Revision: in.revision, Commit: commit, Requirements: []CandidateResult{}}
	for i, head := range heads {
		verdict := judge(head.Requirement, head, &in.bases[i])
		switch verdict.status {
		case StatusMet:
			out.Met++
		case StatusViolated:
			out.Violated++
		default:
			out.Unverifiable++
		}
		out.Requirements = append(out.Requirements, CandidateResult{
			ID: head.Requirement.ID, Status: verdict.status, Transition: verdict.transition,
			Reason: verdict.reason, Observed: head.Observed,
		})
	}
	return out, nil
}

// revisionTree materialises one revision as a detached worktree and returns it
// as a subject, with the function that removes it again.
func revisionTree(
	ctx context.Context, git repo.Git, r repo.Repository, revision, label string,
) (evaluate.Subject, func(context.Context) error, error) {
	if revision == "" {
		return evaluate.Subject{}, nil, errors.New("a revision is needed and none was named")
	}
	worktree, err := repo.AddBaseWorktree(ctx, git, r.Root, revision)
	if err != nil {
		return evaluate.Subject{}, nil, err
	}
	root := filepath.Join(worktree.Dir, filepath.FromSlash(r.ModulePrefix))
	tree, err := os.OpenRoot(root)
	if err != nil {
		return evaluate.Subject{}, nil, errors.Join(fmt.Errorf("opening %s: %w", root, err), worktree.Remove(ctx))
	}
	closeTree := func(ctx context.Context) error {
		return errors.Join(tree.Close(), worktree.Remove(ctx))
	}
	return evaluate.Subject{Label: label, Root: root, Files: tree.FS()}, closeTree, nil
}
