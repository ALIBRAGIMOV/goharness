package change_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/change"
)

// inputsModule adds to the three-package chain what a module is built and
// tested from besides Go: a file base embeds, an assembly source beside top, a
// fixture under base, a package below base, and a file under no package.
func inputsModule(t *testing.T) change.PackageGraph {
	t.Helper()
	root := buildModule(t)
	writeSource(t, root, "base/embed.go",
		"package base\n\nimport _ \"embed\"\n\n//go:embed assets/banner.txt\nvar banner string\n\n"+
			"// Banner returns what the build embedded.\nfunc Banner() string { return banner }\n")
	writeSource(t, root, "base/assets/banner.txt", "banner\n")
	writeSource(t, root, "base/assets/unlisted.txt", "nothing embeds this\n")
	writeSource(t, root, "base/testdata/golden.txt", "golden\n")
	writeSource(t, root, "base/testdata/src/sample.go", "package sample\n")
	writeSource(t, root, "base/inner/inner.go", "package inner\n\n// Value is read by nothing.\nconst Value = 2\n")
	writeSource(t, root, "top/sum_other.s", "// an assembly source this platform does not build\n")
	writeSource(t, root, "docs/guide.md", "# Guide\n")
	writeSource(t, root, "middle/testdata/want.txt", "2\n")
	writeSource(t, root, "middle/middle_test.go", "package middle\n\nimport (\n\t_ \"embed\"\n\t\"testing\"\n)\n\n"+
		"//go:embed testdata/want.txt\nvar want string\n\nfunc TestDoubled(t *testing.T) {\n\tif want == \"\" || Doubled() != 2 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")
	g, err := change.LoadGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	return g
}

func TestAFileThatIsNotGoSourceIsPlacedWithWhatReadsIt(t *testing.T) {
	g := inputsModule(t)
	pkg := func(names ...string) []string {
		out := make([]string, 0, len(names))
		for _, name := range names {
			out = append(out, graphModule+"/"+name)
		}
		return out
	}
	tests := []struct {
		name     string
		entry    change.Entry
		built    []string
		read     []string
		module   bool
		unplaced bool
	}{
		{
			name:  "an embedded file is compiled into the package that embeds it",
			entry: change.Entry{Path: "base/assets/banner.txt", Status: change.StatusModified},
			built: pkg("base"),
		},
		{
			name:  "a file beside an embedded one is read, not built",
			entry: change.Entry{Path: "base/assets/unlisted.txt", Status: change.StatusModified},
			read:  pkg("base"),
		},
		{
			name:  "a file removed from a package that embeds counts as embedded",
			entry: change.Entry{Path: "base/assets/gone.txt", Status: change.StatusDeleted},
			built: pkg("base"),
		},
		{
			name:  "a file moved out of a package that embeds counts at the place it left",
			entry: change.Entry{Path: "docs/banner.txt", Status: change.StatusRenamed, OldPath: "base/assets/old.txt"},
			built: pkg("base"),
		},
		{
			name:  "an assembly source is compiled into its package whatever the platform",
			entry: change.Entry{Path: "top/sum_other.s", Status: change.StatusModified},
			built: pkg("top"),
		},
		{
			name:  "a fixture is read by its package and by the packages below it",
			entry: change.Entry{Path: "base/testdata/golden.txt", Status: change.StatusModified},
			read:  pkg("base", "base/inner"),
		},
		{
			name:  "a Go file under testdata is a fixture",
			entry: change.Entry{Path: "base/testdata/src/sample.go", Status: change.StatusModified},
			read:  pkg("base", "base/inner"),
		},
		{
			name:  "a fixture at the module root is read by every package",
			entry: change.Entry{Path: "testdata/shared.json", Status: change.StatusAdded},
			read:  pkg("base", "base/inner", "cmd/app", "middle", "top", "unrelated"),
		},
		{
			name:  "a file beside a package's source is read by that package",
			entry: change.Entry{Path: "middle/schema.sql", Status: change.StatusAdded},
			read:  pkg("middle"),
		},
		{
			name:   "the module file reaches every package",
			entry:  change.Entry{Path: "go.mod", Status: change.StatusModified},
			module: true,
		},
		{
			name:   "a workspace file reaches every package",
			entry:  change.Entry{Path: "go.work", Status: change.StatusModified},
			module: true,
		},
		{
			name:  "a file a test file embeds is a fixture, read and not built",
			entry: change.Entry{Path: "middle/testdata/want.txt", Status: change.StatusModified},
			read:  pkg("middle"),
		},
		{
			name:   "a vendored file reaches every package",
			entry:  change.Entry{Path: "vendor/example.com/dep/dep.go", Status: change.StatusModified},
			module: true,
		},
		{
			name:     "a file under no package is placed nowhere",
			entry:    change.Entry{Path: "docs/guide.md", Status: change.StatusModified},
			unplaced: true,
		},
		{
			name:  "a Go file of a package is not this function's to place",
			entry: change.Entry{Path: "base/base.go", Status: change.StatusModified},
		},
		{
			name:  "nor is a Go file at the module root",
			entry: change.Entry{Path: "doc.go", Status: change.StatusModified},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := g.InputsFor([]change.Entry{tc.entry}, nil)
			if !slices.Equal(got.Built, tc.built) {
				t.Errorf("built = %v, want %v", got.Built, tc.built)
			}
			if !slices.Equal(got.Read, tc.read) {
				t.Errorf("read = %v, want %v", got.Read, tc.read)
			}
			if got.Module != tc.module {
				t.Errorf("module = %t, want %t", got.Module, tc.module)
			}
			if (len(got.Unplaced) == 1) != tc.unplaced {
				t.Errorf("unplaced = %v, want one entry: %t", got.Unplaced, tc.unplaced)
			}
		})
	}
}

// TestAModuleBuiltFromADirectoryIsPartOfTheBuild covers the edge the import
// graph of one module does not hold: the module replaces another with a
// directory, so a file there is compiled into its packages and is a package of
// neither. A change to one reaches every package, wherever the directory is.
func TestAModuleBuiltFromADirectoryIsPartOfTheBuild(t *testing.T) {
	root := buildModule(t)
	writeSource(t, root, "go.mod", "module "+graphModule+"\n\ngo 1.26\n\n"+
		"require example.com/nested v0.0.0\n\nrequire example.com/beside v0.0.0\n\n"+
		"replace example.com/nested => ./third_party/nested\n\nreplace example.com/beside => ../beside\n")
	writeSource(t, root, "third_party/nested/go.mod", "module example.com/nested\n\ngo 1.26\n")
	writeSource(t, root, "third_party/nested/nested.go", "package nested\n\n// Value is one.\nconst Value = 1\n")
	writeSource(t, root, "../beside/go.mod", "module example.com/beside\n\ngo 1.26\n")
	writeSource(t, root, "../beside/beside.go", "package beside\n\n// Value is two.\nconst Value = 2\n")
	writeSource(t, root, "base/uses.go", "package base\n\nimport (\n\t\"example.com/beside\"\n\t\"example.com/nested\"\n)\n\n"+
		"// Sum adds what the two modules hold.\nconst Sum = nested.Value + beside.Value\n")
	g, err := change.LoadGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}

	nested := []change.Entry{{Path: "third_party/nested/nested.go", Status: change.StatusModified}}
	if got := g.InputsFor(nested, nil); !got.Module || len(got.Unplaced) != 0 {
		t.Errorf("a file of a module replaced by a directory below this one: %+v, want a module change", got)
	}
	if unexamined, faults := g.Unexamined(nested); len(unexamined) != 0 || len(faults) != 0 {
		t.Errorf("a file the build compiles was reported as examined by nothing: %+v %+v", unexamined, faults)
	}
	beside := filepath.Join(filepath.Dir(root), "beside", "beside.go")
	if got := g.InputsFor(nil, []string{beside}); !got.Module {
		t.Errorf("a file of a module replaced by a directory beside this one was not a module change")
	}
	elsewhere := filepath.Join(filepath.Dir(root), "elsewhere", "notes.md")
	if got := g.InputsFor(nil, []string{elsewhere}); got.Module {
		t.Errorf("a file outside every module this one is built from was a module change")
	}
}

// TestATestsImportsAreEdgesOfTheGraph covers the two dependents a graph of
// non-test code never finds: a package whose test file is the only thing in it
// that imports another, and a directory that holds tests and nothing else.
func TestATestsImportsAreEdgesOfTheGraph(t *testing.T) {
	root := buildModule(t)
	writeSource(t, root, "unrelated/unrelated_test.go",
		"package unrelated_test\n\nimport (\n\t\"testing\"\n\n\t\""+graphModule+"/base\"\n\t\""+graphModule+"/unrelated\"\n)\n\n"+
			"func TestStandalone(t *testing.T) {\n\tif unrelated.Standalone() != 0 || base.Value != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")
	writeSource(t, root, "e2e/e2e_test.go",
		"package e2e\n\nimport (\n\t\"testing\"\n\n\t\""+graphModule+"/top\"\n)\n\n"+
			"func TestQuadrupled(t *testing.T) {\n\tif top.Quadrupled() != 4 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")
	g, err := change.LoadGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}

	got := g.Affected([]string{graphModule + "/base"}, change.ScopeFullClosure)
	want := []string{
		graphModule + "/base", graphModule + "/e2e", graphModule + "/middle",
		graphModule + "/top", graphModule + "/unrelated",
	}
	if !slices.Equal(got, want) {
		t.Errorf("affected by base = %v, want %v", got, want)
	}
	if pkg, ok := g.PackageForFile("e2e/e2e_test.go"); !ok || pkg != graphModule+"/e2e" {
		t.Errorf("a directory of tests alone resolved to %q, %t; want its own package", pkg, ok)
	}
	buildable := g.Buildable([]string{graphModule + "/e2e", graphModule + "/top"})
	if !slices.Equal(buildable, []string{graphModule + "/top"}) {
		t.Errorf("buildable = %v, want the one package with code that is not a test", buildable)
	}
	if unexamined, faults := g.Unexamined([]change.Entry{{Path: "e2e/e2e_test.go", Status: change.StatusModified}}); len(unexamined)+len(faults) != 0 {
		t.Errorf("a test file in a directory of tests alone was reported unexamined: %+v %+v", unexamined, faults)
	}
	if errs := g.Errors(); len(errs) != 0 {
		t.Errorf("a clean module loaded with errors: %+v", errs)
	}
}

// TestAModuleBelowTheOneItReplacesKeepsItsOwnFiles covers the local module
// that sits above this one: a module in a subdirectory that replaces its
// parent with a directory. Every file of the subdirectory is below the
// parent's directory too, and taking them for the parent's made each one a
// change to what the module is built with and none of them a file whose
// build could be checked.
func TestAModuleBelowTheOneItReplacesKeepsItsOwnFiles(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving temp dir: %v", err)
	}
	writeSource(t, parent, "go.mod", "module example.com/parent\n\ngo 1.26\n")
	writeSource(t, parent, "parent.go", "package parent\n\n// Value is one.\nconst Value = 1\n")
	root := filepath.Join(parent, "tools")
	writeSource(t, root, "go.mod", "module example.com/parent/tools\n\ngo 1.26\n\n"+
		"require example.com/parent v0.0.0\n\nreplace example.com/parent => ../\n")
	writeSource(t, root, "gen/gen.go", "package gen\n\nimport \"example.com/parent\"\n\n// Value is the parent's.\nconst Value = parent.Value\n")
	writeSource(t, root, "gen/hidden.go", "//go:build ignore\n\npackage gen\n\n// Hidden is never compiled.\nconst Hidden = 1\n")
	writeSource(t, root, "docs/notes.md", "# Notes\n")
	g, err := change.LoadGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}

	hidden := []change.Entry{{Path: "gen/hidden.go", Status: change.StatusAdded}}
	if unexamined, _ := g.Unexamined(hidden); len(unexamined) != 1 {
		t.Errorf("a file of this module the build leaves out was not reported: %+v", unexamined)
	}
	notes := g.InputsFor([]change.Entry{{Path: "docs/notes.md", Status: change.StatusModified}}, nil)
	if notes.Module || len(notes.Unplaced) != 1 {
		t.Errorf("a document of this module = %+v, want it unplaced and no change to the build", notes)
	}
	if got := g.InputsFor(nil, []string{filepath.Join(parent, "parent.go")}); !got.Module {
		t.Errorf("a file of the parent module this one is built from was not a module change")
	}
	if got := g.InputsFor(nil, []string{filepath.Join(parent, "go.work")}); !got.Module {
		t.Errorf("a workspace file above the module was not a module change")
	}
}

// TestAFileIsPlacedWithTheSourceThatNamesIt covers what where a file is does
// not say: a test that reads a file above its own package, a test that runs a
// program it cannot import, and a file outside the module. Each is found by
// the path the source spells. The same reading tells a file only tests name,
// which is a fixture wherever it is kept, from one the code names, which is
// the code's own data.
func TestAFileIsPlacedWithTheSourceThatNamesIt(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving temp dir: %v", err)
	}
	root := filepath.Join(repo, "svc")
	writeSource(t, root, "go.mod", "module "+graphModule+"\n\ngo 1.26\n")
	writeSource(t, root, "VERSION", "1.2.3\n")
	writeSource(t, root, "internal/ver/ver.go", "package ver\n\n// Name is the product.\nconst Name = \"svc\"\n")
	writeSource(t, root, "internal/ver/ver_test.go", "package ver\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n"+
		"func TestVersionFile(t *testing.T) {\n\tif _, err := os.ReadFile(\"../../VERSION\"); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n")
	writeSource(t, root, "cmd/hello/main.go", "package main\n\nfunc main() {}\n")
	writeSource(t, root, "e2e/e2e_test.go", "package e2e\n\nimport (\n\t\"os/exec\"\n\t\"testing\"\n)\n\n"+
		"func TestHello(t *testing.T) {\n\tif err := exec.CommandContext(t.Context(), \"go\", \"run\", \"../cmd/hello\").Run(); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n")
	writeSource(t, root, "render/render.go", "package render\n\nimport \"os\"\n\n"+
		"// Table reads the table the code ships with.\nfunc Table() ([]byte, error) { return os.ReadFile(\"tables/factors.txt\") }\n")
	writeSource(t, root, "render/render_test.go", "package render\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n"+
		"func TestGolden(t *testing.T) {\n\tif _, err := os.ReadFile(\"golden/banner.golden\"); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n")
	writeSource(t, root, "render/golden/banner.golden", "banner\n")
	writeSource(t, root, "render/tables/factors.txt", "km 1000\n")
	writeSource(t, root, "other/other.go", "package other\n\n// Value is one.\nconst Value = 1\n")
	writeSource(t, root, "other/other_test.go", "package other\n\nimport \"testing\"\n\n"+
		"func TestWord(t *testing.T) {\n\tif greeting := \"hello\"; greeting == \"\" {\n\t\tt.Fatal(\"no greeting\")\n\t}\n}\n")
	writeSource(t, root, "shell/shell_test.go", "package shell\n\nimport (\n\t\"os/exec\"\n\t\"testing\"\n)\n\n"+
		"func TestHelloThroughAShell(t *testing.T) {\n\tif err := exec.CommandContext(t.Context(), \"sh\", \"-c\", \"go run ../cmd/hello --name world\").Run(); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n")
	writeSource(t, root, "deploy/schema/tables.sql", "create table t (id int);\n")
	writeSource(t, root, "words/words.go", "package words\n\n// Problem is what a failed deploy reports.\n"+
		"const Problem = \"the schema of this deploy is out of date\"\n")
	writeSource(t, root, "loader/loader.go", "package loader\n\nimport \"path/filepath\"\n\n"+
		"// Dir is where the tables are kept.\nfunc Dir(root string) string { return filepath.Join(root, \"deploy\", \"schema\") }\n")
	writeSource(t, root, "psql/psql.go", "package psql\n\n// Args is how the tables are loaded.\n"+
		"const Args = \"psql --file=tables.sql\"\n")
	g, err := change.LoadGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadGraph: %v", err)
	}
	modified := func(rel string) []change.Entry { return []change.Entry{{Path: rel, Status: change.StatusModified}} }

	// A file's own name counts wherever a string holds it. The name of a
	// directory is a word like any other, and counts where it is written as a
	// path: in one, or as a string that is nothing else. A sentence that
	// happens to use the word reads no file.
	tables := g.InputsFor(modified("deploy/schema/tables.sql"), nil)
	if !slices.Equal(tables.Built, []string{graphModule + "/loader", graphModule + "/psql"}) {
		t.Errorf("a file below directories a sentence names = %+v, want the code that writes the path and the code that names the file", tables)
	}

	above := g.InputsFor(modified("VERSION"), nil)
	if !slices.Equal(above.Read, []string{graphModule + "/internal/ver"}) || len(above.Unplaced) != 0 {
		t.Errorf("a file read from two directories below it = %+v, want the package whose test names it", above)
	}
	// A program is looked for among everything a change reaches, since the
	// test runs it as built from whatever it imports; and only where its
	// directory ends a path, since its name alone is a common word.
	if got := g.ProgramReaders([]string{graphModule + "/cmd/hello", graphModule + "/other"}); !slices.Equal(got, []string{graphModule + "/e2e", graphModule + "/shell"}) {
		t.Errorf("readers of a program tests run by its path = %v, want the two packages that run it", got)
	}
	shared := g.InputsFor(nil, []string{filepath.Join(repo, "testdata", "shared.json")})
	if len(shared.Read) != len(g.Packages()) {
		t.Errorf("a fixture above the module = %v, want every package: any of them can reach it", shared.Read)
	}
	golden := g.InputsFor(modified("render/golden/banner.golden"), nil)
	if _, fixture := golden.Fixtures["render/golden/banner.golden"]; !fixture {
		t.Errorf("a golden file only a test names is not a fixture: %+v", golden)
	}
	table := g.InputsFor(modified("render/tables/factors.txt"), nil)
	if len(table.Fixtures) != 0 || !slices.Equal(table.Built, []string{graphModule + "/render"}) {
		t.Errorf("a table the code reads = %+v, want it part of what its package does and no fixture", table)
	}
}
