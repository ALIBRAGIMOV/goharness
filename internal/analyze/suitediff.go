package analyze

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// SuiteDiff says which tests of a package's earlier suite could answer
// differently from the later suite's, were both compiled against the same
// code and run on the same fixtures.
//
// A test the later revision kept as it was, calling helpers it kept as they
// were, is the same test in both suites, and the later suite's run of it is
// already an answer. What can differ is a test whose own code changed or went
// away, and a test that uses a declaration of the test files that did.
type SuiteDiff struct {
	// Whole says no test can be left out: the later revision changed what
	// every test starts from, or a file could not be read as Go.
	Whole bool
	// Moved names the earlier suite's tests that can differ, sorted.
	Moved []string
	// Earlier and Later are the tests of the two suites by name.
	Earlier map[string]TestDecl
	Later   map[string]TestDecl
}

// TestDecl is one function the testing package runs by name, in one tree.
type TestDecl struct {
	File string
	Line int
	// Digest identifies the function's source, byte for byte and with its
	// comments. A comment is not left out because some comments are what a
	// test expects: the output an example must print is one, and so is a
	// directive above a declaration.
	Digest string
}

// DiffSuites compares the test files of one package directory in two trees.
//
// It reads syntax and resolves nothing, so a use is any identifier spelled
// like a declaration that changed. That selects a test for the wrong reason
// now and then, which costs a run, and never leaves one out.
//
// Whatever every test starts from makes the whole suite differ when it
// differs in any way, an addition included: a TestMain, an init, an import
// made for its effect, a variable set by a call. A test never names any of
// them, and each decides the state all of them run in. The later revision
// adding one is the case that matters most, since it is how a suite is made
// to pass on code that changed: the earlier suite, which does not have it, is
// then the only one that sees the code as it is.
func DiffSuites(ctx context.Context, earlier, later fs.FS, dir string) (SuiteDiff, error) {
	before, err := suiteDecls(ctx, earlier, dir)
	if err != nil {
		return SuiteDiff{}, err
	}
	after, err := suiteDecls(ctx, later, dir)
	if err != nil {
		return SuiteDiff{}, err
	}
	diff := SuiteDiff{Earlier: before.declared, Later: after.declared}
	if before.opaque || after.opaque || setupDiffers(before, after) {
		diff.Whole = true
		return diff, nil
	}
	changed := map[string]bool{}
	mark := func(set declSet, key string) {
		changed[set.names[key]] = true
		// A method is reached through its type and through every interface
		// the type satisfies, by code that never spells the method's name.
		if receiver := set.receivers[key]; receiver != "" {
			changed[receiver] = true
		}
	}
	for key, was := range before.digests {
		if now, kept := after.digests[key]; !kept || !slices.Equal(now, was) {
			mark(before, key)
		}
	}
	// A method the later revision adds changes what its type does for tests
	// that were not touched: a String method is enough.
	for key := range after.digests {
		if _, had := before.digests[key]; !had && after.receivers[key] != "" {
			mark(after, key)
		}
	}
	for grew := true; grew; {
		grew = false
		for key, uses := range before.uses {
			name := before.names[key]
			if changed[name] || !reaches(uses, changed) {
				continue
			}
			if before.setup[key] {
				diff.Whole = true
				return diff, nil
			}
			changed[name], grew = true, true
			if receiver := before.receivers[key]; receiver != "" && !changed[receiver] {
				changed[receiver] = true
			}
		}
	}
	for key := range before.tests {
		if changed[before.names[key]] || reaches(before.uses[key], changed) {
			diff.Moved = append(diff.Moved, before.names[key])
		}
	}
	slices.Sort(diff.Moved)
	return diff, nil
}

// setupDiffers reports whether the two suites start their tests from
// different state: a setup declaration one has and the other lacks, or one
// they hold differently.
func setupDiffers(before, after declSet) bool {
	for key := range before.setup {
		if before.setup[key] && !slices.Equal(before.digests[key], after.digests[key]) {
			return true
		}
	}
	for key := range after.setup {
		if after.setup[key] && !slices.Equal(before.digests[key], after.digests[key]) {
			return true
		}
	}
	return false
}

func reaches(uses map[string]bool, changed map[string]bool) bool {
	for name := range changed {
		if uses[name] {
			return true
		}
	}
	return false
}

// declSet is the top-level declarations of a package's test files.
type declSet struct {
	// digests holds the printed code of every declaration under one key, as a
	// list because a file set may declare init more than once.
	digests map[string][]string
	// names maps a key to the identifier other code refers to it by.
	names map[string]string
	// uses holds the identifiers each declaration mentions.
	uses map[string]map[string]bool
	// tests marks the functions the testing package runs by name, and setup
	// the declarations every test starts from: TestMain, init, an import made
	// for its effect, and a variable that a call sets or that is kept under
	// the blank name.
	tests map[string]bool
	setup map[string]bool
	// receivers maps a method's key to the type it is declared on.
	receivers map[string]string
	// declared is every test function with where it is.
	declared map[string]TestDecl
	// opaque says a file did not parse.
	opaque bool
}

func suiteDecls(ctx context.Context, tree fs.FS, dir string) (declSet, error) {
	set := declSet{
		digests: map[string][]string{}, names: map[string]string{}, uses: map[string]map[string]bool{},
		tests: map[string]bool{}, setup: map[string]bool{}, declared: map[string]TestDecl{},
		receivers: map[string]string{},
	}
	entries, err := fs.ReadDir(tree, dir)
	if errors.Is(err, fs.ErrNotExist) {
		// A directory the tree does not have holds no tests.
		return set, nil
	}
	if err != nil {
		return declSet{}, fmt.Errorf("listing the tests in %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return declSet{}, err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		rel := path.Join(dir, entry.Name())
		src, err := fs.ReadFile(tree, rel)
		if err != nil {
			return declSet{}, fmt.Errorf("reading %s: %w", rel, err)
		}
		file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			set.opaque = true
			continue
		}
		// The imports are part of every declaration of the file: the same
		// bytes under another import are another program.
		var imports []string
		for _, spec := range file.Imports {
			name := ""
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports = append(imports, name+" "+spec.Path.Value)
		}
		slices.Sort(imports)
		for _, decl := range file.Decls {
			set.add(fset, rel, src, strings.Join(imports, "\n"), decl)
		}
	}
	return set, nil
}

func (s *declSet) add(fset *token.FileSet, rel string, src []byte, imports string, decl ast.Decl) {
	digest := sourceDigest(fset, src, imports, decl)
	switch d := decl.(type) {
	case *ast.FuncDecl:
		key, name := d.Name.Name, d.Name.Name
		if d.Recv != nil && len(d.Recv.List) > 0 {
			receiver := receiverName(d.Recv.List[0].Type)
			key = receiver + "." + name
			s.receivers[key] = receiver
		}
		s.record(key, name, digest, d)
		s.setup[key] = d.Recv == nil && (name == "TestMain" || name == "init")
		if d.Recv == nil && isTestEntry(name) && name != "TestMain" {
			s.tests[key] = true
			s.declared[name] = TestDecl{File: rel, Line: fset.Position(d.Pos()).Line, Digest: digest}
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch sp := spec.(type) {
			case *ast.ImportSpec:
				if sp.Name == nil || sp.Name.Name != "_" {
					continue
				}
				importPath, err := strconv.Unquote(sp.Path.Value)
				if err != nil {
					continue
				}
				key := "import _ " + importPath
				s.record(key, key, importPath, nil)
				s.setup[key] = true
			case *ast.TypeSpec:
				s.record(sp.Name.Name, sp.Name.Name, digest, d)
			case *ast.ValueSpec:
				for _, name := range sp.Names {
					s.record(name.Name, name.Name, digest, d)
					s.setup[name.Name] = s.setup[name.Name] || name.Name == "_" || calls(sp)
				}
			}
		}
	}
}

// calls reports a variable declaration with a call among its initialisers,
// which does something when the package starts whether or not a test names
// the variable.
func calls(spec *ast.ValueSpec) bool {
	found := false
	for _, value := range spec.Values {
		ast.Inspect(value, func(n ast.Node) bool {
			if _, ok := n.(*ast.CallExpr); ok {
				found = true
			}
			return !found
		})
	}
	return found
}

// sourceDigest hashes the bytes of one declaration, from the start of its doc
// comment to its end, together with the imports of the file it is in.
func sourceDigest(fset *token.FileSet, src []byte, imports string, decl ast.Decl) string {
	from := decl.Pos()
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Doc != nil {
			from = d.Doc.Pos()
		}
	case *ast.GenDecl:
		if d.Doc != nil {
			from = d.Doc.Pos()
		}
	}
	start, end := fset.Position(from).Offset, fset.Position(decl.End()).Offset
	if start < 0 || end > len(src) || start > end {
		start, end = 0, len(src)
	}
	sum := sha256.Sum256(slices.Concat([]byte(imports), []byte{0}, src[start:end]))
	return hex.EncodeToString(sum[:])
}

func (s *declSet) record(key, name, digest string, node ast.Node) {
	s.digests[key] = append(s.digests[key], digest)
	s.names[key] = name
	if node == nil {
		return
	}
	uses := s.uses[key]
	if uses == nil {
		uses = map[string]bool{}
		s.uses[key] = uses
	}
	ast.Inspect(node, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok {
			uses[ident.Name] = true
		}
		return true
	})
	// A declaration does not use itself by being named.
	delete(uses, name)
}

// receiverName is the type a method is declared on, without its pointer and
// its type parameters.
func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.IndexListExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	default:
		return ""
	}
}

// isTestEntry reports a function name the testing package runs.
func isTestEntry(name string) bool {
	for _, prefix := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		if prefixedName(name, prefix) {
			return true
		}
	}
	return false
}
