package evaluate

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ast/astutil"
)

// taken is what one round of pruning took out of a suite.
type taken struct {
	// tests names the test functions removed.
	tests []string
	// any says a declaration was removed, so building again can get further
	// than the last build did.
	any bool
}

// position finds the compiler's "file:line:" at the start of a diagnostic.
// The file is matched by its name alone: the suite's files are the only test
// files in the build, and the directory the compiler prints, with whichever
// separator the platform uses, is relative to wherever it ran.
var position = regexp.MustCompile(`(?m)^(?:\S*[/\\])?([^\s/\\:]+_test\.go):(\d+):`)

// prune takes out of a suite's test files the declarations the compiler
// rejected, with everything in those files that mentions one of them, so the
// tests that have nothing to do with what changed can be built and run.
//
// Leaving a declaration out is safe only when nothing that stays could mean
// something else without it: a test that formats a value whose String method
// went still compiles, and prints something else. So nothing is left to the
// compiler. A declaration goes with every declaration that mentions its
// name, a method goes with its type, and the tests among them are named.
//
// What every test starts from cannot go at all, since a suite without it is
// another suite: TestMain, init, an import, a variable set by a call or kept
// for its effect. When one is rejected, or mentions something that is, the
// suite stays unbuilt. The copies are written below dir and named in sources.
func prune(dir string, sources []suiteSource, output string) (taken, error) {
	rejected := map[string][]int{}
	for _, match := range position.FindAllStringSubmatch(output, -1) {
		if line, err := strconv.Atoi(match[2]); err == nil {
			rejected[match[1]] = append(rejected[match[1]], line)
		}
	}
	set, ok, err := parseSuite(sources)
	if err != nil || !ok {
		return taken{}, err
	}
	if !set.reject(rejected) || !set.close() {
		return taken{}, nil
	}
	var out taken
	for i, file := range set.files {
		rewritten, tests, changed, err := file.without()
		if err != nil {
			return taken{}, err
		}
		if !changed {
			continue
		}
		rel := filepath.Join("pruned", sources[i].name)
		if err := writeInto(dir, rel, rewritten); err != nil {
			return taken{}, err
		}
		sources[i].path = filepath.Join(dir, rel)
		out.tests = append(out.tests, tests...)
		out.any = true
	}
	return out, nil
}

// suiteFiles is every test file of a suite, parsed, with what is to go.
type suiteFiles struct {
	files []*suiteFile
	// gone holds the names whose declarations are removed. Anything that
	// mentions one goes too.
	gone map[string]bool
}

// suiteFile is one parsed test file.
type suiteFile struct {
	name   string
	fset   *token.FileSet
	parsed *ast.File
	remove map[ast.Decl]bool
}

// parseSuite parses the suite's files as they are now. A file the parser
// cannot read is one the compiler positioned an error in and this cannot
// edit, so the suite is reported unparsed.
func parseSuite(sources []suiteSource) (suiteFiles, bool, error) {
	set := suiteFiles{gone: map[string]bool{}}
	for _, source := range sources {
		src, err := os.ReadFile(source.path)
		if err != nil {
			return suiteFiles{}, false, fmt.Errorf("reading a test file of the suite: %w", err)
		}
		fset := token.NewFileSet()
		parsed, readable := parsedTestFile(fset, source.path, src)
		if !readable {
			return suiteFiles{}, false, nil
		}
		set.files = append(set.files, &suiteFile{
			name: source.name, fset: fset, parsed: parsed, remove: map[ast.Decl]bool{},
		})
	}
	return set, true, nil
}

// parsedTestFile parses one test file, and reports false for one the parser
// cannot read. Object resolution stays on, because it is what astutil reads
// to tell a use of an import from a local of the same name.
func parsedTestFile(fset *token.FileSet, file string, src []byte) (*ast.File, bool) {
	parsed, err := parser.ParseFile(fset, file, src, parser.ParseComments)
	return parsed, err == nil
}

// reject marks the declarations the compiler rejected. It reports false when
// a rejected line is somewhere nothing may be removed from.
func (s *suiteFiles) reject(rejected map[string][]int) bool {
	for _, file := range s.files {
		for _, line := range rejected[file.name] {
			decl := declAt(file.fset, file.parsed, line)
			if decl == nil || !s.mark(file, decl) {
				return false
			}
		}
	}
	return true
}

// close marks every declaration that mentions a removed name, until none is
// left. It reports false when one of them may not be removed.
func (s *suiteFiles) close() bool {
	for grew := true; grew; {
		grew = false
		for _, file := range s.files {
			for _, decl := range file.parsed.Decls {
				// An import names a package and never a declaration of the
				// suite, whatever it is called.
				if gen, isGen := decl.(*ast.GenDecl); isGen && gen.Tok == token.IMPORT {
					continue
				}
				if file.remove[decl] || !mentions(decl, s.gone) {
					continue
				}
				if !s.mark(file, decl) {
					return false
				}
				grew = true
			}
		}
	}
	return true
}

// mark removes one declaration and records the names that go with it. A
// method takes its type and the type's other methods, because a type that
// lost a method still satisfies fewer interfaces and formats differently, and
// nothing that uses it would fail to compile for that.
func (s *suiteFiles) mark(file *suiteFile, decl ast.Decl) bool {
	if fixed(decl) {
		return false
	}
	file.remove[decl] = true
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil {
			s.gone[d.Name.Name] = true
			return true
		}
		receiver := receiverType(d.Recv)
		if !s.markType(receiver) {
			// The type is not the suite's to remove: the method was added to
			// a type of the code. What mentions the method by name goes.
			s.gone[d.Name.Name] = true
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch sp := spec.(type) {
			case *ast.TypeSpec:
				s.gone[sp.Name.Name] = true
				s.markMethods(sp.Name.Name)
			case *ast.ValueSpec:
				for _, name := range sp.Names {
					s.gone[name.Name] = true
				}
			}
		}
	}
	return true
}

// markType removes the declaration of a type of the suite and its methods,
// and reports whether the suite declares that type.
func (s *suiteFiles) markType(name string) bool {
	for _, file := range s.files {
		for _, decl := range file.parsed.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				if sp, isType := spec.(*ast.TypeSpec); isType && sp.Name.Name == name {
					if !file.remove[decl] {
						file.remove[decl] = true
						s.gone[name] = true
						s.markMethods(name)
					}
					return true
				}
			}
		}
	}
	return false
}

// markMethods removes every method the suite declares on one type.
func (s *suiteFiles) markMethods(receiver string) {
	for _, file := range s.files {
		for _, decl := range file.parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && receiverType(fn.Recv) == receiver {
				file.remove[decl] = true
			}
		}
	}
}

// fixed reports a declaration a suite cannot lose and still be the suite.
func fixed(decl ast.Decl) bool {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Recv == nil && (d.Name.Name == "TestMain" || d.Name.Name == "init")
	case *ast.GenDecl:
		if d.Tok == token.IMPORT {
			return true
		}
		if d.Tok != token.VAR {
			return false
		}
		for _, spec := range d.Specs {
			if sp, ok := spec.(*ast.ValueSpec); ok && initialises(sp) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// initialises reports a variable whose declaration does something when the
// package starts: it is kept under the blank name, or a call sets it.
func initialises(spec *ast.ValueSpec) bool {
	for _, name := range spec.Names {
		if name.Name == "_" {
			return true
		}
	}
	called := false
	for _, value := range spec.Values {
		ast.Inspect(value, func(n ast.Node) bool {
			if _, ok := n.(*ast.CallExpr); ok {
				called = true
			}
			return !called
		})
	}
	return called
}

// mentions reports whether a declaration refers to one of the names.
//
// A local variable that happens to be called what a removed declaration was
// called is no reference to it, and taking it for one left out tests that had
// nothing to do with what was removed. So a name the declaration declares for
// itself, as a parameter, a variable, a constant or a type anywhere inside it,
// is taken to be its own wherever it appears there. That reading can miss a
// use of the package's name in a function that also has a local of that name;
// such a use does not compile once the package's is gone, and the compiler's
// own line for it removes the declaration in the next round.
func mentions(decl ast.Decl, names map[string]bool) bool {
	local := declaredInside(decl)
	found := false
	ast.Inspect(decl, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok && names[ident.Name] && !local[ident.Name] {
			found = true
		}
		return !found
	})
	return found
}

// declaredInside collects the names a declaration declares within itself.
func declaredInside(decl ast.Decl) map[string]bool {
	out := map[string]bool{}
	fields := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				out[name.Name] = true
			}
		}
	}
	signature := func(fn *ast.FuncType) {
		fields(fn.TypeParams)
		fields(fn.Params)
		fields(fn.Results)
	}
	defined := func(exprs []ast.Expr) {
		for _, expr := range exprs {
			if ident, ok := expr.(*ast.Ident); ok {
				out[ident.Name] = true
			}
		}
	}
	var body ast.Node = decl
	if fn, ok := decl.(*ast.FuncDecl); ok {
		fields(fn.Recv)
		signature(fn.Type)
		if fn.Body == nil {
			return out
		}
		body = fn.Body
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			signature(node.Type)
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				defined(node.Lhs)
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				defined([]ast.Expr{node.Key, node.Value})
			}
		case *ast.GenDecl:
			// The declaration under inspection declares the package's names,
			// not its own; one nested inside it declares locals.
			if ast.Decl(node) == decl {
				return true
			}
			for _, spec := range node.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					out[sp.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range sp.Names {
						out[name.Name] = true
					}
				}
			}
		}
		return true
	})
	return out
}

// receiverType is the name of the type a method is declared on, without its
// pointer and its type parameters.
func receiverType(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	expr := recv.List[0].Type
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name
		default:
			return ""
		}
	}
}

// without returns the file with its marked declarations taken out, the
// imports only they used removed, and the names of the test functions among
// them. changed is false for a file that loses nothing.
func (f *suiteFile) without() (rewritten []byte, tests []string, changed bool, err error) {
	if len(f.remove) == 0 {
		return nil, nil, false, nil
	}
	used := map[*ast.ImportSpec]bool{}
	for _, spec := range f.parsed.Imports {
		used[spec] = usesImport(f.parsed, spec)
	}
	var spans []span
	f.parsed.Decls = slices.DeleteFunc(f.parsed.Decls, func(decl ast.Decl) bool {
		if !f.remove[decl] {
			return false
		}
		spans = append(spans, spanOf(decl))
		if fn, isFunc := decl.(*ast.FuncDecl); isFunc && fn.Recv == nil && isTestName(fn.Name.Name) {
			tests = append(tests, fn.Name.Name)
		}
		return true
	})
	f.parsed.Comments = slices.DeleteFunc(f.parsed.Comments, func(group *ast.CommentGroup) bool {
		return slices.ContainsFunc(spans, func(s span) bool { return s.holds(group.Pos()) })
	})
	// An import goes only when it was seen in use before and is not now. One
	// whose package name cannot be read off its path is never seen in use,
	// and deleting it on that reading would take every test that needs it.
	for _, spec := range slices.Clone(f.parsed.Imports) {
		if !used[spec] || usesImport(f.parsed, spec) {
			continue
		}
		importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
		if unquoteErr != nil {
			continue
		}
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		}
		astutil.DeleteNamedImport(f.fset, f.parsed, name, importPath)
	}
	var buf bytes.Buffer
	if err := format.Node(&buf, f.fset, f.parsed); err != nil {
		return nil, nil, false, fmt.Errorf("printing a test file of the suite: %w", err)
	}
	return buf.Bytes(), tests, true, nil
}

// usesImport reports whether a file refers to one of its imports by name. An
// import made for its effect or into the file's own scope is always in use.
func usesImport(file *ast.File, spec *ast.ImportSpec) bool {
	if spec.Name != nil && (spec.Name.Name == "_" || spec.Name.Name == ".") {
		return true
	}
	importPath, err := strconv.Unquote(spec.Path.Value)
	if err != nil {
		return true
	}
	if spec.Name != nil {
		return astutil.UsesImport(file, importPath) || mentionsName(file, spec.Name.Name)
	}
	return astutil.UsesImport(file, importPath)
}

// mentionsName reports whether a file selects from a package name.
func mentionsName(file *ast.File, name string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return !found
		}
		if ident, isIdent := sel.X.(*ast.Ident); isIdent && ident.Name == name {
			found = true
		}
		return !found
	})
	return found
}

// span is the source range of one declaration, its doc comment included.
type span struct{ from, to token.Pos }

func (s span) holds(pos token.Pos) bool { return pos >= s.from && pos <= s.to }

func spanOf(decl ast.Decl) span {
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
	return span{from: from, to: decl.End()}
}

// declAt returns the top-level declaration a line falls in.
func declAt(fset *token.FileSet, file *ast.File, line int) ast.Decl {
	for _, decl := range file.Decls {
		s := spanOf(decl)
		if fset.Position(s.from).Line <= line && line <= fset.Position(s.to).Line {
			return decl
		}
	}
	return nil
}

// isTestName reports a function the testing package runs by its name.
func isTestName(name string) bool {
	for _, prefix := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
