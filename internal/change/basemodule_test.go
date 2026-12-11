package change_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
)

// scriptedGit answers each git query from a table keyed by its arguments. A
// query the table does not hold is an error, so a case also proves which
// queries were not needed.
type scriptedGit map[string]string

func (g scriptedGit) Run(_ context.Context, _ string, args ...string) (string, error) {
	query := strings.Join(args, " ")
	answer, known := g[query]
	if !known {
		return "", errors.New("unexpected git query: " + query)
	}
	return answer, nil
}

func (g scriptedGit) Available(context.Context) bool { return true }

const (
	hereQuery = "ls-tree --name-only base -- go.mod"
	treeQuery = "ls-tree -r --name-only --full-tree base"
)

func locate(t *testing.T, git scriptedGit) (change.ChangeSet, error) {
	t.Helper()
	cs := change.ChangeSet{Base: "base", BaseOrigin: change.BaseFromHead}
	r := repo.Repository{Root: "/repo/svc", GitRoot: "/repo", ModulePath: "example.com/svc", HasGit: true}
	err := change.LocateModule(t.Context(), git, r, &cs)
	return cs, err
}

func TestLocateModuleTellsHereFromNowhereFromElsewhere(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		git       scriptedGit
		newModule bool
		movedFrom string
	}{
		"the base revision holds the module where it is": {
			git: scriptedGit{hereQuery: "go.mod"},
		},
		"the base revision holds no module of this path": {
			git: scriptedGit{
				hereQuery: "", treeQuery: "README.md\ntools/go.mod\ndocs/go.mod.md",
				"show base:tools/go.mod": "module example.com/tools\n\ngo 1.27\n",
			},
			newModule: true,
		},
		"the base revision holds the module in another directory": {
			git: scriptedGit{
				hereQuery: "", treeQuery: "README.md\ntools/go.mod\nservices/old/go.mod",
				"show base:tools/go.mod":        "module example.com/tools\n",
				"show base:services/old/go.mod": "module example.com/svc\n\ngo 1.27\n",
			},
			movedFrom: "services/old",
		},
		"the base revision holds the module at the repository root": {
			git: scriptedGit{
				hereQuery: "", treeQuery: "go.mod\nmain.go",
				"show base:go.mod": "module example.com/svc\n",
			},
			movedFrom: ".",
		},
	}
	for name, tc := range cases {
		cs, err := locate(t, tc.git)
		if err != nil {
			t.Errorf("LocateModule where %s: %v", name, err)
			continue
		}
		if cs.NewModule != tc.newModule || cs.MovedFrom != tc.movedFrom {
			t.Errorf("LocateModule where %s: new module = %t, moved from = %q, want %t, %q",
				name, cs.NewModule, cs.MovedFrom, tc.newModule, tc.movedFrom)
		}
	}
}

// TestLocateModuleNeverGuessesPastAGitThatWillNotAnswer holds each query's
// failure to an error: a module called new because git could not list the base
// revision would lose every comparison on a guess.
func TestLocateModuleNeverGuessesPastAGitThatWillNotAnswer(t *testing.T) {
	t.Parallel()
	for name, git := range map[string]scriptedGit{
		"the first query fails": {},
		"the listing fails":     {hereQuery: ""},
		"a go.mod cannot be read": {
			hereQuery: "", treeQuery: "tools/go.mod",
		},
	} {
		cs, err := locate(t, git)
		if err == nil {
			t.Errorf("LocateModule when %s = nil error, new module %t, want the git failure reported", name, cs.NewModule)
		}
		if cs.NewModule || cs.MovedFrom != "" {
			t.Errorf("LocateModule when %s decided new module = %t, moved from = %q on a failed query",
				name, cs.NewModule, cs.MovedFrom)
		}
	}
}

func TestLocateModuleAsksNothingWithoutABase(t *testing.T) {
	t.Parallel()
	cs := change.ChangeSet{BaseOrigin: change.BaseUnavailable}
	r := repo.Repository{Root: "/repo", ModulePath: "example.com/svc", HasGit: true}
	if err := change.LocateModule(t.Context(), scriptedGit{}, r, &cs); err != nil {
		t.Fatalf("LocateModule without a base queried git: %v", err)
	}
	if cs.NewModule || cs.MovedFrom != "" {
		t.Errorf("LocateModule without a base decided new module = %t, moved from = %q", cs.NewModule, cs.MovedFrom)
	}
}
