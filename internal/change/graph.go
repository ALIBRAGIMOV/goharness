package change

import (
	"context"
	"fmt"
	"go/build"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// Package is one loaded Go package, reduced to what scoping needs.
type Package struct {
	PkgPath string
	Name    string
	Dir     string
	GoFiles []string
	// Inputs are the files the go command compiles into the package that are
	// not Go source: what it embeds, its assembly, its C sources.
	Inputs []string
	// Embeds says the package has an embed directive, whatever it matches.
	Embeds bool
	// Source says the package has Go files that are not tests. A directory of
	// tests alone is a package the go command tests and cannot build.
	Source  bool
	Imports []string
	Errors  []PackageError
}

// PackageError is a load or type-check error attached to a package.
//
// Resolution separates the two kinds apart from each other for good: a package
// that does not parse or does not type-check is a defect in the change, while a
// package the go command could not even list is a module the machine could not
// obtain. The first is evidence; the second is a run that established nothing.
type PackageError struct {
	File       string
	Line       int
	Column     int
	Message    string
	Resolution bool
}

// PackageGraph is the loaded module with a precomputed reverse-dependency
// index.
type PackageGraph struct {
	Root     string
	packages map[string]Package
	reverse  map[string][]string
	byDir    map[string]string
	// local are the directories of the other modules this one is built from
	// out of a working tree rather than out of the module cache: the target of
	// a replace directive that names a directory, and the other modules of a
	// workspace. Their files are compiled into this module's packages and are
	// no package of it.
	local []string
}

// graphLoadMode deliberately stops short of NeedTypes. Scoping needs names,
// files, and the import edges; type checking the whole module on every run
// costs more than every other check combined and only duplicates what go build
// already reports precisely. Loader errors still surface as compile evidence,
// and go build remains the authority on type errors.
//
// NeedDeps is present for one field of a dependency: the module it comes
// from, which is how a module built out of a directory beside this one is
// told from one built out of the module cache. The go command lists every
// dependency to answer NeedImports either way, so asking costs no second
// invocation.
//
// The embed fields are present because a file a package embeds is part of what
// the package compiles to, and a change to one has to select that package as a
// change to a Go file does.
const graphLoadMode = packages.NeedName |
	packages.NeedFiles |
	packages.NeedCompiledGoFiles |
	packages.NeedImports |
	packages.NeedModule |
	packages.NeedDeps |
	packages.NeedForTest |
	packages.NeedEmbedFiles |
	packages.NeedEmbedPatterns

// LoadGraph loads every package in the module rooted at dir.
func LoadGraph(ctx context.Context, dir string) (PackageGraph, error) {
	return loadGraphWith(ctx, dir, graphLoadMode)
}

func loadGraphWith(ctx context.Context, dir string, mode packages.LoadMode) (PackageGraph, error) {
	cfg := &packages.Config{
		Context: ctx,
		Mode:    mode,
		Dir:     dir,
		// The tests are loaded with the packages because they are part of
		// what a change reaches. A test file's imports are edges the code it
		// tests does not have, and a directory of tests alone is a package the
		// go command runs and that nothing but its tests declares. A graph
		// without them selects no test for a change that only tests observe.
		Tests: true,
		// The loader shells out to the go command, so it gets the same sanitised
		// environment as every other subprocess: GOFLAGS could otherwise add build
		// tags and change which files this graph contains at all.
		Env: tool.VerificationEnv(nil),
	}
	loaded, err := packages.Load(cfg, "./...")
	if err != nil {
		return PackageGraph{}, fmt.Errorf("loading package graph: %w", err)
	}
	g := PackageGraph{
		Root:     dir,
		packages: map[string]Package{},
		reverse:  map[string][]string{},
		byDir:    map[string]string{},
	}
	// Only the matched root packages belong to the module. Dependencies are
	// reachable through Imports but must never enter scope, or full-scope runs
	// would lint and test the standard library.
	//
	// The loader returns a package up to four times: as itself, recompiled
	// with its test files, as its external test package, and as the generated
	// main of its test binary. The first three are one package to everything
	// that runs on it, under the import path the go command tests it by.
	mains := testMains(loaded)
	for _, p := range loaded {
		if p.PkgPath == "" || mains[p.ID] {
			continue
		}
		key := p.PkgPath
		if p.ForTest != "" {
			key = p.ForTest
		}
		g.packages[key] = g.packages[key].with(key, p)
	}
	for path, p := range g.packages {
		if p.Dir != "" {
			g.byDir[p.Dir] = path
		}
		for _, imp := range p.Imports {
			if _, ok := g.packages[imp]; ok {
				g.reverse[imp] = append(g.reverse[imp], path)
			}
		}
	}
	for k := range g.reverse {
		slices.Sort(g.reverse[k])
	}
	g.local = localModules(loaded, dir)
	return g, nil
}

// localModules returns the directories of the modules the loaded packages are
// built from that are neither the module at root nor a copy in the module
// cache.
func localModules(loaded []*packages.Package, root string) []string {
	set := map[string]bool{}
	packages.Visit(loaded, nil, func(p *packages.Package) {
		module := p.Module
		if module == nil {
			return
		}
		dir := ""
		switch {
		case module.Replace != nil && module.Replace.Version == "":
			dir = module.Replace.Dir
		case module.Replace == nil && module.Main:
			dir = module.Dir
		}
		if dir != "" && filepath.Clean(dir) != filepath.Clean(root) {
			set[filepath.Clean(dir)] = true
		}
	})
	return sortedKeys(set)
}

// inLocalModule reports whether an absolute path lies in another module this
// one is built from out of a working tree.
//
// A local module can sit above this one: a module in a subdirectory that
// replaces its parent with "../". Everything below this module's root is then
// below that directory as well and is still this module's, so a path inside
// this module belongs to a local module only where that module's directory is
// itself inside this one.
func (g PackageGraph) inLocalModule(abs string) bool {
	inside := below(abs, g.Root)
	for _, dir := range g.local {
		if inside && !below(dir, g.Root) {
			continue
		}
		if below(abs, dir) {
			return true
		}
	}
	return false
}

// LocalModuleWithin returns a directory this module is built from, out of a
// working tree, that lies inside one directory and outside another. It is how
// a base revision checked out beside the working tree is seen to be reading
// the working tree's files: its go.mod names one of their directories by an
// absolute path.
func (g PackageGraph) LocalModuleWithin(inside, outside string) (string, bool) {
	for _, dir := range g.local {
		if (dir == inside || below(dir, inside)) && dir != outside && !below(dir, outside) {
			return dir, true
		}
	}
	return "", false
}

// below reports whether a path lies strictly below a directory.
func below(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

// CompiledFiles returns every module-relative Go file the go command places
// in a package or in its tests for this build configuration. It is the go
// command's own answer to which files are built, cgo and platform included.
func (g PackageGraph) CompiledFiles() map[string]bool { return g.compiledFiles() }

// testMains names the generated main packages of the test binaries among the
// loaded packages. A package recompiled for a test carries the binary it was
// recompiled for in brackets after its own name, which is the only place the
// loader says which of its results are such mains.
func testMains(loaded []*packages.Package) map[string]bool {
	out := map[string]bool{}
	for _, p := range loaded {
		if _, binary, found := strings.Cut(p.ID, " ["); found {
			out[strings.TrimSuffix(binary, "]")] = true
		}
	}
	return out
}

// with folds one of the loader's results for a package into what is known of
// it: its files, the files it is built from, and everything it or its tests
// import.
func (pkg Package) with(key string, p *packages.Package) Package {
	pkg.PkgPath = key
	// The package's own name wins over its external test package's, which is
	// the same name with a suffix and decides nothing.
	if pkg.Name == "" || p.ForTest == "" {
		pkg.Name = p.Name
	}
	pkg.Source = pkg.Source || (p.ForTest == "" && len(p.GoFiles) > 0)
	pkg.GoFiles = merged(pkg.GoFiles, p.GoFiles)
	if pkg.Dir == "" && len(pkg.GoFiles) > 0 {
		pkg.Dir = filepath.Dir(pkg.GoFiles[0])
	}
	// What a test file embeds is a fixture and no part of what the package is
	// built from: it is read by the tests, and a change to it moves what they
	// expect, not what the package does.
	if p.ForTest == "" {
		pkg.Inputs = merged(pkg.Inputs, slices.Concat(p.OtherFiles, p.EmbedFiles))
		pkg.Embeds = pkg.Embeds || len(p.EmbedPatterns) > 0
	}
	// The map key is the import path as written, which is the one part of an
	// import entry the loader fills in whatever it loaded of the dependency.
	// An external test package imports the package it tests; that is not an
	// edge between two packages.
	for importPath := range p.Imports {
		if importPath != key {
			pkg.Imports = merged(pkg.Imports, []string{importPath})
		}
	}
	for _, e := range p.Errors {
		file, line, col := splitPos(e.Pos)
		reported := PackageError{
			File: file, Line: line, Column: col, Message: e.Msg,
			Resolution: e.Kind == packages.ListError,
		}
		// A file compiled into two of the loader's results reports its error
		// in both.
		if !slices.Contains(pkg.Errors, reported) {
			pkg.Errors = append(pkg.Errors, reported)
		}
	}
	return pkg
}

// merged returns the sorted union of two lists.
func merged(list, more []string) []string {
	out := slices.Concat(list, more)
	slices.Sort(out)
	return slices.Compact(out)
}

func splitPos(pos string) (file string, line, col int) {
	parts := strings.Split(pos, ":")
	if len(parts) < 3 {
		return pos, 0, 0
	}
	line = atoi(parts[len(parts)-2])
	col = atoi(parts[len(parts)-1])
	return strings.Join(parts[:len(parts)-2], ":"), line, col
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// Packages returns every loaded package path, sorted.
func (g PackageGraph) Packages() []string {
	out := make([]string, 0, len(g.packages))
	for p := range g.packages {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Errors returns the parse and type-check errors in the graph, sorted. They are
// defects in the code and belong in the report as evidence.
func (g PackageGraph) Errors() []PackageError {
	return g.errorsWhere(false)
}

// ResolutionErrors returns the errors that stopped the go command from listing a
// package at all, which is a module the machine could not obtain rather than
// anything the change did.
func (g PackageGraph) ResolutionErrors() []PackageError {
	return g.errorsWhere(true)
}

func (g PackageGraph) errorsWhere(resolution bool) []PackageError {
	var out []PackageError
	for _, path := range g.Packages() {
		for _, e := range g.packages[path].Errors {
			if e.Resolution == resolution {
				out = append(out, e)
			}
		}
	}
	return out
}

// PackageForFile maps a repository-relative file path to its package by
// directory, which also resolves _test.go files that the loader excludes.
func (g PackageGraph) PackageForFile(relFile string) (string, bool) {
	dir := filepath.Join(g.Root, filepath.Dir(filepath.FromSlash(relFile)))
	path, ok := g.byDir[dir]
	return path, ok
}

// Scope describes how far reverse dependencies are followed.
type Scope int

// Reverse-dependency scopes.
const (
	ScopeChangedOnly Scope = iota
	ScopeDirectDependents
	ScopeFullClosure
)

// Affected returns the packages a set of seed packages can affect under the
// given scope, sorted and including the seeds themselves.
func (g PackageGraph) Affected(seeds []string, scope Scope) []string {
	selected := map[string]bool{}
	var queue []string
	for _, s := range seeds {
		if _, ok := g.packages[s]; ok && !selected[s] {
			selected[s] = true
			queue = append(queue, s)
		}
	}
	if scope == ScopeChangedOnly {
		return sortedKeys(selected)
	}
	frontier := queue
	for depth := 0; len(frontier) > 0; depth++ {
		var next []string
		for _, p := range frontier {
			for _, dep := range g.reverse[p] {
				if selected[dep] {
					continue
				}
				selected[dep] = true
				next = append(next, dep)
			}
		}
		if scope == ScopeDirectDependents {
			break
		}
		frontier = next
	}
	return sortedKeys(selected)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SeedPackages maps changed Go files onto the packages that contain them.
func (g PackageGraph) SeedPackages(relFiles []string) []string {
	set := map[string]bool{}
	for _, f := range relFiles {
		if path, ok := g.PackageForFile(f); ok {
			set[path] = true
		}
	}
	return sortedKeys(set)
}

// FilesFor returns every Go file in the directories of the given packages,
// module-relative and sorted. Reading the directory rather than the loader's
// file list keeps _test.go files in scope; testdata directories stay out of
// scope because they are never package directories.
func (g PackageGraph) FilesFor(pkgPaths []string) ([]string, error) {
	set := map[string]bool{}
	for _, p := range pkgPaths {
		pkg, ok := g.packages[p]
		if !ok || pkg.Dir == "" {
			continue
		}
		entries, err := os.ReadDir(pkg.Dir)
		if err != nil {
			return nil, fmt.Errorf("listing package directory %s: %w", pkg.Dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			rel, relErr := filepath.Rel(g.Root, filepath.Join(pkg.Dir, e.Name()))
			if relErr != nil {
				continue
			}
			set[filepath.ToSlash(rel)] = true
		}
	}
	return sortedKeys(set), nil
}

// Unexamined is a changed Go file that no check in this run could look at,
// together with the reason the toolchain passed it over.
type Unexamined struct {
	Path   string
	Reason string
}

// Unresolved is a changed Go file the harness could not inspect at all, with
// the error that stopped it.
//
// It is deliberately a different type from Unexamined. "The build configuration
// excludes this file" is a fact about the repository; "the harness could not
// read this file" is a fact about the harness, and stating the second in the
// grammar of the first sends a reader looking for a build-constraint problem
// that does not exist. The two must not share a channel.
type Unresolved struct {
	Path string
	Err  error
}

// Unexamined returns the changed Go files that this run's build configuration
// excludes from every package, so a caller can report the gap instead of
// mistaking silence for approval.
//
// Deleted files have nothing left to examine, and the directories Go itself
// never builds (testdata, vendor, and names beginning with a dot or an
// underscore) hold no code this module compiles. Everything else that no
// package claims is a file the change altered and nothing checked.
func (g PackageGraph) Unexamined(entries []Entry) ([]Unexamined, []Unresolved) {
	compiled := g.compiledFiles()
	var out []Unexamined
	var faults []Unresolved
	for _, e := range entries {
		if e.Status == StatusDeleted || !strings.HasSuffix(e.Path, ".go") || excludedByConvention(e.Path) {
			continue
		}
		if compiled[e.Path] || g.inLocalModule(filepath.Join(g.Root, filepath.FromSlash(e.Path))) {
			continue
		}
		dir := filepath.Join(g.Root, filepath.FromSlash(path.Dir(e.Path)))
		name := path.Base(e.Path)
		if _, isPackage := g.byDir[dir]; isPackage && strings.HasSuffix(name, "_test.go") {
			if matched, err := build.Default.MatchFile(dir, name); err == nil && matched {
				continue
			}
		}
		reason, err := exclusionReason(dir, name)
		if err != nil {
			faults = append(faults, Unresolved{Path: e.Path, Err: err})
			continue
		}
		out = append(out, Unexamined{Path: e.Path, Reason: reason})
	}
	return out, faults
}

// exclusionReason explains why the toolchain compiles nothing from a file, or
// returns the error that stopped the harness from finding out. A caller must
// keep the two apart: only the first is a statement about the repository.
func exclusionReason(dir, name string) (string, error) {
	matched, err := build.Default.MatchFile(dir, name)
	switch {
	case err != nil:
		return "", err
	case !matched:
		return fmt.Sprintf("build constraints exclude it from GOOS=%s GOARCH=%s",
			build.Default.GOOS, build.Default.GOARCH), nil
	default:
		return "no package in this module compiles it", nil
	}
}

// compiledFiles is every module-relative file the loader placed in a package
// for this build configuration.
func (g PackageGraph) compiledFiles() map[string]bool {
	out := map[string]bool{}
	for _, pkg := range g.packages {
		for _, abs := range pkg.GoFiles {
			rel, err := filepath.Rel(g.Root, abs)
			if err != nil {
				continue
			}
			out[filepath.ToSlash(rel)] = true
		}
	}
	return out
}

// excludedByConvention reports the directories the go command never builds from,
// so a change inside them is not a gap in coverage.
func excludedByConvention(rel string) bool {
	for segment := range strings.SplitSeq(path.Dir(rel), "/") {
		// The module root is spelled as a dot and is no dot directory.
		if segment == "." {
			continue
		}
		if segment == "testdata" || segment == "vendor" ||
			strings.HasPrefix(segment, "_") || strings.HasPrefix(segment, ".") {
			return true
		}
	}
	return false
}

// DirAndName returns a package's absolute directory and its package name.
func (g PackageGraph) DirAndName(pkgPath string) (dir, name string, ok bool) {
	pkg, found := g.packages[pkgPath]
	if !found || pkg.Dir == "" {
		return "", "", false
	}
	return pkg.Dir, pkg.Name, true
}

// HasMainPackage reports whether any of the given packages produces an
// executable, which decides whether go build needs an output directory.
func (g PackageGraph) HasMainPackage(pkgPaths []string) bool {
	for _, p := range pkgPaths {
		if pkg, ok := g.packages[p]; ok && pkg.Name == "main" {
			return true
		}
	}
	return false
}

// Buildable returns the packages among the given ones that go build accepts:
// those with Go files that are not tests.
func (g PackageGraph) Buildable(pkgPaths []string) []string {
	out := make([]string, 0, len(pkgPaths))
	for _, p := range pkgPaths {
		if g.packages[p].Source {
			out = append(out, p)
		}
	}
	return out
}

// PatternsFor turns package paths into go tool command-line patterns.
func (g PackageGraph) PatternsFor(pkgPaths []string) []string {
	out := make([]string, 0, len(pkgPaths))
	for _, p := range pkgPaths {
		if _, ok := g.packages[p]; ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// RelDirsFor turns package paths into "./dir" patterns rooted at the module,
// the form external linters accept most reliably.
func (g PackageGraph) RelDirsFor(pkgPaths []string) []string {
	set := map[string]bool{}
	for _, p := range pkgPaths {
		pkg, ok := g.packages[p]
		if !ok || pkg.Dir == "" {
			continue
		}
		rel, err := filepath.Rel(g.Root, pkg.Dir)
		if err != nil {
			continue
		}
		set["./"+filepath.ToSlash(rel)] = true
	}
	return sortedKeys(set)
}
