package analyze

import (
	"context"
	"fmt"
	"go/ast"
	"go/build"
	"go/doc"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DeclaredTest is one test function the go command compiles into a package's
// test binary and runs by its name.
type DeclaredTest struct {
	// Dir is the package directory below the tree's root, in slash form.
	Dir  string
	Name string
	File string
	Line int
}

// DeclaredTests lists the functions of the given package directories that go
// test runs by name, in directory, file and source order: tests, fuzz targets,
// which run their seed inputs, and examples that state the output they expect.
//
// It answers what a test binary holds without asking the binary, because the
// binary is what cannot be trusted to say: one whose TestMain never calls
// m.Run lists nothing and runs nothing, and reports success. built says
// whether the run compiles a file, which only the go command knows; the rules
// for what counts as a test in a compiled file are the go command's own.
func DeclaredTests(
	ctx context.Context, tree fs.FS, dirs []string, built func(rel string) (bool, error),
) ([]DeclaredTest, error) {
	var out []DeclaredTest
	fset := token.NewFileSet()
	for _, dir := range slices.Sorted(slices.Values(dirs)) {
		entries, err := fs.ReadDir(tree, dir)
		if err != nil {
			return nil, fmt.Errorf("listing the tests in %s: %w", dir, err)
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			rel := path.Join(dir, entry.Name())
			compiled, err := built(rel)
			if err != nil {
				return nil, err
			}
			if !compiled {
				continue
			}
			src, err := fs.ReadFile(tree, rel)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", rel, err)
			}
			for _, fn := range declaredIn(fset, rel, src) {
				out = append(out, DeclaredTest{
					Dir: dir, Name: fn.Name.Name, File: rel, Line: fset.Position(fn.Pos()).Line,
				})
			}
		}
	}
	return out, nil
}

// declaredIn returns the functions of one test file that go test runs. A file
// that does not parse fails its package's build, which the test run reports;
// it declares nothing that could have run.
func declaredIn(fset *token.FileSet, rel string, src []byte) []*ast.FuncDecl {
	file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil
	}
	expecting := map[string]bool{}
	for _, example := range doc.Examples(file) {
		expecting["Example"+example.Name] = example.Output != "" || example.EmptyOutput
	}
	var out []*ast.FuncDecl
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if runByGoTest(fn, "Test", "T") || runByGoTest(fn, "Fuzz", "F") || expecting[fn.Name.Name] {
			out = append(out, fn)
		}
	}
	return out
}

// RaceConstraint says how the race detector's build tag bears on one file:
// without reports a file only a build without the detector compiles, and only
// a file that needs it. Both are false for a file the tag does not decide.
//
// The two answers are differences between two readings of the same
// constraints, so whatever else decides the file, the platform or cgo, is the
// same in both and drops out.
func RaceConstraint(tree fs.FS, rel string) (without, only bool, err error) {
	match := func(tags ...string) (bool, error) {
		ctxt := build.Default
		ctxt.BuildTags = slices.Concat(ctxt.BuildTags, tags)
		ctxt.JoinPath = path.Join
		ctxt.OpenFile = func(name string) (io.ReadCloser, error) { return tree.Open(name) }
		return ctxt.MatchFile(path.Dir(rel), path.Base(rel))
	}
	plain, err := match()
	if err != nil {
		return false, false, fmt.Errorf("reading build constraints of %s: %w", rel, err)
	}
	raced, err := match("race")
	if err != nil {
		return false, false, fmt.Errorf("reading build constraints of %s: %w", rel, err)
	}
	return plain && !raced, raced && !plain, nil
}

// runByGoTest reports a function the go command registers under one prefix:
// the name, no receiver, no type parameter, no result, and one parameter that
// is a pointer to a type of the given name.
func runByGoTest(fn *ast.FuncDecl, prefix, param string) bool {
	if fn.Recv != nil || !prefixedName(fn.Name.Name, prefix) {
		return false
	}
	if fn.Type.TypeParams != nil && len(fn.Type.TypeParams.List) > 0 {
		return false
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	pointer, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch named := pointer.X.(type) {
	case *ast.Ident:
		return named.Name == param
	case *ast.SelectorExpr:
		return named.Sel.Name == param
	default:
		return false
	}
}

// prefixedName reports a name of the form prefix followed by nothing or by
// something that does not begin with a lower-case letter, which is how the
// testing package tells TestMe from Testify.
func prefixedName(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	first, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(first)
}
