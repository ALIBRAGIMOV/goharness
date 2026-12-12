package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// ExplorationSchemaID identifies the document one exploration writes.
const ExplorationSchemaID = "goharness.exploration/v1"

// ExploreOptions is one exploration: a bundle, a budget, and the share of the
// search this process takes.
type ExploreOptions struct {
	Dir string
	// Requirements is a bundle directory; empty reads the working tree's
	// committed bundle.
	Requirements string
	Budget       requirement.Budget
	Workers      int
	Shard        evaluate.Shard
	Logger       *slog.Logger
	Limit        int
}

// Exploration is what a search of the fuzz requirements covered and found. It
// is an input to a decision and not one: a counterexample in it becomes
// evidence when it is added to the bundle and a verification replays it.
type Exploration struct {
	Schema string `json:"schema"`
	// BundleDigest and Revision say what was searched, so that parts of one
	// search can be told from parts of two.
	BundleDigest string `json:"bundleDigest"`
	Revision     string `json:"revision"`
	Budget       string `json:"budget"`
	// Shards lists the parts of the search this document holds, as "2/8".
	Shards  []string            `json:"shards"`
	Results []ExplorationResult `json:"results"`
}

// ExplorationResult is one requirement's share of an exploration.
type ExplorationResult struct {
	Requirement string `json:"requirement"`
	// Package is the bundle directory of the evaluator, which is where a
	// counterexample belongs once it is kept.
	Package  string `json:"package"`
	Function string `json:"function"`
	// Replay says whether the evaluator's recorded inputs passed before the
	// search began. A requirement that already fails is not searched.
	Replay     string        `json:"replay"`
	Seeds      []int         `json:"seeds"`
	Executions int64         `json:"executions"`
	Incomplete bool          `json:"incomplete"`
	Class      string        `json:"class,omitempty"`
	Observed   []string      `json:"observed,omitempty"`
	Input      *FailureInput `json:"input,omitzero"`
}

// Explore searches the working tree for inputs the bundle's fuzz evaluators
// reject, under a budget, taking one shard of the search.
func Explore(ctx context.Context, opts ExploreOptions) (_ Exploration, err error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	runner := tool.ExecRunner{}
	r, err := repo.Discover(ctx, repo.ExecGit{Runner: runner}, opts.Dir)
	if err != nil {
		return Exploration{}, err
	}
	bundle, err := loadHeldOut(cmp.Or(opts.Requirements, filepath.Join(r.Root, filepath.FromSlash(requirement.Dir))))
	if err != nil {
		return Exploration{}, fmt.Errorf("reading the requirements: %w", err)
	}
	var searched []requirement.Requirement
	for _, req := range bundle.Requirements {
		if req.Kind == requirement.KindFuzz && !req.Exhaustive() {
			searched = append(searched, req)
		}
	}
	tree, err := os.OpenRoot(r.Root)
	if err != nil {
		return Exploration{}, fmt.Errorf("opening %s: %w", r.Root, err)
	}
	defer func() { err = errors.Join(err, tree.Close()) }()
	scratch, err := os.MkdirTemp("", "goharness-explore-")
	if err != nil {
		return Exploration{}, fmt.Errorf("creating the exploration scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()

	goVersion, versionErr := tool.ResolveGoVersion(ctx, runner, r.Root)
	if versionErr != nil {
		goVersion = tool.GoVersion()
	}
	session := &evaluate.Session{Runner: runner, Logger: logger, Scratch: scratch, GoVersion: goVersion, Limit: opts.Limit}
	outcomes, err := session.Evaluate(ctx, bundle, searched,
		evaluate.Subject{Label: "head", Root: r.Root, Files: tree.FS()},
		evaluate.Effort{Repeats: 1, Budget: opts.Budget, Workers: opts.Workers, Race: true, Shard: opts.Shard})
	if err != nil {
		return Exploration{}, err
	}
	out := Exploration{
		Schema: ExplorationSchemaID, BundleDigest: bundle.Digest(), Revision: r.Head,
		Budget: opts.Budget.String(), Shards: []string{shardName(opts.Shard)}, Results: []ExplorationResult{},
	}
	for _, o := range outcomes {
		out.Results = append(out.Results, explorationResult(o))
	}
	return out, nil
}

func shardName(s evaluate.Shard) string {
	if s.Count <= 1 {
		return "1/1"
	}
	return fmt.Sprintf("%d/%d", s.Index, s.Count)
}

func explorationResult(o evaluate.Outcome) ExplorationResult {
	res := ExplorationResult{
		Requirement: o.Requirement.ID, Package: o.Requirement.Dir, Function: o.Requirement.Func,
		Replay: string(o.State), Seeds: []int{},
	}
	if explored := o.Explored; explored != nil {
		res.Seeds, res.Executions, res.Incomplete = append(res.Seeds, explored.Seeds...), explored.Executions, explored.Incomplete
		res.Replay = string(evaluate.Passed)
	}
	if cx := o.Counterexample; cx != nil {
		res.Class, res.Observed = string(o.Class), o.Observed
		res.Input = &FailureInput{File: cx.File, Content: cx.Content, Seed: cx.Seed}
	}
	return res
}

// MergeExplorations folds the parts of one search into one document.
//
// The fold does not depend on the order the parts are given in: seeds are
// sorted, executions are summed, and where several parts hold a counterexample
// for one requirement the one from the lowest seed is kept. Parts that searched
// different bundles or different revisions are refused, since their union
// would describe a search nobody ran.
func MergeExplorations(parts []Exploration) (Exploration, error) {
	if len(parts) == 0 {
		return Exploration{}, errors.New("there is nothing to merge")
	}
	out := Exploration{
		Schema: ExplorationSchemaID, BundleDigest: parts[0].BundleDigest, Revision: parts[0].Revision,
		Budget: parts[0].Budget, Results: []ExplorationResult{},
	}
	byID := map[string]*ExplorationResult{}
	for _, part := range parts {
		if part.BundleDigest != out.BundleDigest || part.Revision != out.Revision || part.Budget != out.Budget {
			return Exploration{}, fmt.Errorf("the parts are not of one search: bundle %s at %s under %s, and bundle %s at %s under %s",
				out.BundleDigest, out.Revision, out.Budget, part.BundleDigest, part.Revision, part.Budget)
		}
		out.Shards = append(out.Shards, part.Shards...)
		for _, res := range part.Results {
			merged, known := byID[res.Requirement]
			if !known {
				copied := res
				copied.Seeds = slices.Clone(res.Seeds)
				byID[res.Requirement] = &copied
				continue
			}
			mergeResult(merged, res)
		}
	}
	slices.Sort(out.Shards)
	if dup := slices.Compact(slices.Clone(out.Shards)); len(dup) != len(out.Shards) {
		return Exploration{}, fmt.Errorf("a shard appears twice among %s", strings.Join(out.Shards, ", "))
	}
	for _, id := range slices.Sorted(mapKeysOf(byID)) {
		res := byID[id]
		slices.Sort(res.Seeds)
		out.Results = append(out.Results, *res)
	}
	return out, nil
}

func mergeResult(into *ExplorationResult, from ExplorationResult) {
	into.Seeds = append(into.Seeds, from.Seeds...)
	into.Executions += from.Executions
	into.Incomplete = into.Incomplete || from.Incomplete
	if from.Replay != string(evaluate.Passed) {
		into.Replay = from.Replay
	}
	if from.Input != nil && (into.Input == nil || from.Input.Seed < into.Input.Seed) {
		into.Input, into.Class, into.Observed = from.Input, from.Class, from.Observed
	}
}

func mapKeysOf(m map[string]*ExplorationResult) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// WriteCorpus writes every counterexample of an exploration below dir, each
// where go test looks for it relative to its evaluator's package. With dir set
// to a bundle's root, the inputs land in the bundle, and the next verification
// replays them.
func WriteCorpus(dir string, exploration Exploration) (written []string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", dir, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	for _, res := range exploration.Results {
		if res.Input == nil {
			continue
		}
		rel := filepath.FromSlash(path.Join(res.Package, res.Input.File))
		if err := root.MkdirAll(filepath.Dir(rel), 0o750); err != nil {
			return nil, fmt.Errorf("creating %s: %w", filepath.Dir(rel), err)
		}
		if err := root.WriteFile(rel, []byte(res.Input.Content), 0o600); err != nil {
			return nil, fmt.Errorf("writing %s: %w", rel, err)
		}
		written = append(written, filepath.ToSlash(rel))
	}
	return written, nil
}
