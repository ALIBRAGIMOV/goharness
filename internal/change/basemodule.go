package change

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/repo"
)

// LocateModule records on the change set what the base revision holds of the
// module under verification: the module itself, nothing, or the same module in
// another directory.
//
// The three are different verdicts. A module that sits where it sat is compared
// against itself. One the base does not hold at all is the change, so there is
// nothing to compare and everything in it is new. One the base holds somewhere
// else was moved, and judging it as new would drop every comparison the move
// was not entitled to drop: a test weakened on the way would have no earlier
// version to be measured against.
func LocateModule(ctx context.Context, git repo.Git, r repo.Repository, cs *ChangeSet) error {
	if !cs.HasBase() || !r.HasGit {
		return nil
	}
	here, err := git.Run(ctx, r.Root, "ls-tree", "--name-only", cs.Base, "--", "go.mod")
	if err != nil {
		return fmt.Errorf("looking for go.mod at %s: %w", cs.Base, err)
	}
	if strings.TrimSpace(here) != "" {
		return nil
	}
	queryDir := r.Root
	if r.GitRoot != "" {
		queryDir = r.GitRoot
	}
	listed, err := git.Run(ctx, queryDir, "ls-tree", "-r", "--name-only", "--full-tree", cs.Base)
	if err != nil {
		return fmt.Errorf("listing the files of %s: %w", cs.Base, err)
	}
	for file := range strings.SplitSeq(listed, "\n") {
		file = strings.TrimSpace(file)
		if path.Base(file) != "go.mod" {
			continue
		}
		src, err := git.Run(ctx, queryDir, "show", cs.Base+":"+file)
		if err != nil {
			return fmt.Errorf("reading %s at %s: %w", file, cs.Base, err)
		}
		if repo.ModulePathOf(src) == r.ModulePath {
			cs.MovedFrom = path.Dir(file)
			return nil
		}
	}
	cs.NewModule = true
	return nil
}
