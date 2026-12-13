package change

import (
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Inputs places the changed files that are not the Go source of a package.
//
// A scope seeded from Go files alone answers for a change to a Go file and for
// nothing else, and a module is built and tested from more than that: a file
// the build embeds, an assembly source, a fixture a test opens, the module
// file that decides which code a dependency is. A change to any of them moves
// what the tests observe without touching a line the Go-file seeding reads.
type Inputs struct {
	// Built are the packages one of the files is compiled into. The change is
	// a change to those packages, so their dependents are in scope as well.
	Built []string
	// Read are the packages whose tests can reach one of the files: every
	// package at or above the file, for a file under a testdata directory
	// every package below the directory that holds it, and every package
	// whose test files spell the file's name or a directory on its path. Only
	// their own tests are selected; nothing imports a fixture. A package whose
	// other code spells the file reads it while it runs, which makes the file
	// part of what that package does: it is in Built.
	Read []string
	// Module says the change moved what the module is built with: go.mod,
	// go.sum, a workspace file, the vendor directory, or a file of another
	// module that this one is built from out of a working tree. No import
	// edge of this module says which packages that reaches, so every package
	// is rebuilt and retested.
	Module bool
	// Unplaced are the files that are no package's input by any rule.
	Unplaced []string
	// Fixtures maps each changed file that is part of what tests expect, and
	// no part of what the module is built from or runs on, to the packages
	// whose tests read it. A fixture is known by convention and by nothing
	// subtler: a file under a testdata directory that no package compiles in,
	// or a file named as a golden file is. Who names a file does not tell the
	// two kinds apart: a test names the code's own data when it passes the
	// path in, and nothing names a golden file that is found by a pattern.
	// Paths are module-relative; a file outside the module is under its
	// absolute path.
	Fixtures map[string][]string
}

// InputsFor classifies every changed file that Go-file seeding does not read.
//
// Placing a file with the tests that read it is a convention and a reading
// of the source, not an analysis: a test can open any path it can put
// together. Unplaced names the files the rules chose nothing for, so the
// limit is visible where it applies.
//
// outside are the changed files the repository holds and the module does not,
// as absolute paths.
func (g PackageGraph) InputsFor(entries []Entry, outside []string) Inputs {
	p := placement{
		g: g, dirs: g.relativeDirs(),
		built: map[string]bool{}, read: map[string]bool{}, elements: map[string]bool{},
		placed: map[string]bool{},
	}
	for _, e := range entries {
		for _, file := range []changedPath{
			{rel: e.Path, entry: e.Path, gone: e.Status == StatusDeleted},
			{rel: e.OldPath, entry: e.Path, gone: true},
		} {
			if file.rel != "" {
				p.consider(file)
			}
		}
	}
	for _, abs := range outside {
		p.considerOutside(abs)
	}
	p.finish()
	// An entry with two sides, a file that moved, is placed when either is.
	p.in.Unplaced = slices.DeleteFunc(p.in.Unplaced, func(entry string) bool { return p.placed[entry] })
	slices.Sort(p.in.Unplaced)
	p.in.Unplaced = slices.Compact(p.in.Unplaced)
	p.in.Built, p.in.Read = sortedKeys(p.built), sortedKeys(p.read)
	return p.in
}

// changedPath is one side of a change entry: a module-relative path, the
// entry it belongs to, and whether the tree under verification still holds a
// file there.
type changedPath struct {
	rel   string
	entry string
	gone  bool
}

// placement is one classification in progress.
type placement struct {
	g           PackageGraph
	dirs        map[string]string
	built, read map[string]bool
	in          Inputs
	// pending are the files whose readers are still to be looked for in the
	// source, each with the packages its place already gave it.
	pending []pendingFile
	// elements is everything the source is to be searched for.
	elements map[string]bool
	// placed holds the entries some rule has placed already.
	placed map[string]bool
}

// pendingFile is one changed file that is not Go source and is compiled into
// nothing.
type pendingFile struct {
	key     string
	entry   string
	rel     string
	byPlace map[string]bool
	fixture bool
	outside bool
}

// consider classifies one file of the module.
func (p *placement) consider(file changedPath) {
	g := p.g
	abs := filepath.Join(g.Root, filepath.FromSlash(file.rel))
	switch {
	case isModuleFile(file.rel), g.inLocalModule(abs):
		p.in.Module, p.placed[file.entry] = true, true
	case isPackageSource(file.rel):
	default:
		built, byPlace := g.place(file, p.dirs)
		if len(built) > 0 {
			maps.Copy(p.built, built)
			maps.Copy(p.read, byPlace)
			p.placed[file.entry] = true
			return
		}
		p.wait(pendingFile{
			key: file.rel, entry: file.entry, rel: file.rel, byPlace: byPlace,
			fixture: isFixture(file.rel),
		})
	}
}

// considerOutside classifies one changed file the repository holds outside
// the module. It matters where the module is built from it, where it is a
// fixture in a testdata directory above the module, which every package can
// reach by a relative path, and where the source names it.
func (p *placement) considerOutside(abs string) {
	g := p.g
	if g.inLocalModule(abs) || isWorkspaceFile(filepath.Base(abs)) {
		p.in.Module = true
		return
	}
	rel, err := filepath.Rel(g.Root, abs)
	if err != nil {
		return
	}
	rel = filepath.ToSlash(rel)
	byPlace := map[string]bool{}
	if before, _, found := strings.Cut(filepath.ToSlash(abs), "/testdata/"); found && below(g.Root, filepath.FromSlash(before)) {
		for pkgPath := range p.dirs {
			byPlace[pkgPath] = true
		}
	}
	p.wait(pendingFile{key: abs, rel: rel, byPlace: byPlace, fixture: isFixture(rel), outside: true})
}

func (p *placement) wait(file pendingFile) {
	p.pending = append(p.pending, file)
	for _, element := range elementsOf(file.rel) {
		p.elements[element] = true
	}
}

// finish reads the source once for everything that was waiting on it and
// settles each file: who reads it, whether it is a fixture, whether anything
// was chosen for it at all.
func (p *placement) finish() {
	spelled := p.g.mentionsOf(p.elements)
	for _, file := range p.pending {
		readers := maps.Clone(file.byPlace)
		for i, element := range elementsOf(file.rel) {
			// The file's own name comes first and counts wherever it is
			// written; the name of a directory counts where it is a path.
			least := inPath
			if i == 0 {
				least = asWord
			}
			maps.Copy(readers, written(spelled.tests, element, least))
			code := written(spelled.code, element, least)
			// Code that spells the file opens it while it runs, so the file
			// decides what that package does for everything that imports it.
			// A fixture is the exception: it is the tests' whoever names it.
			if file.fixture {
				maps.Copy(readers, code)
				continue
			}
			maps.Copy(p.built, code)
			if len(code) > 0 {
				p.placed[file.entry] = true
			}
		}
		maps.Copy(p.read, readers)
		switch {
		case file.outside:
		case len(readers) == 0:
			p.in.Unplaced = append(p.in.Unplaced, file.entry)
		default:
			p.placed[file.entry] = true
		}
		if file.fixture {
			if p.in.Fixtures == nil {
				p.in.Fixtures = map[string][]string{}
			}
			p.in.Fixtures[file.key] = merged(p.in.Fixtures[file.key], sortedKeys(readers))
		}
	}
}

// ProgramReaders returns the packages whose source spells the directory of
// one of the given programs. A program is run and cannot be imported, so the
// tests that start it by "go run ../cmd/hello" have no edge to it; and what
// they depend on is the program as built, which changes whenever anything it
// imports does. So this is asked of every program a change reaches and not
// only of the ones it edits.
func (g PackageGraph) ProgramReaders(pkgPaths []string) []string {
	names := map[string]bool{}
	for _, pkgPath := range pkgPaths {
		pkg, ok := g.packages[pkgPath]
		if !ok || pkg.Name != "main" || pkg.Dir == "" {
			continue
		}
		if name := filepath.Base(pkg.Dir); filepath.Clean(pkg.Dir) != filepath.Clean(g.Root) {
			names[name] = true
			continue
		}
		// A program at the module root is reached as the directory above the
		// test, or by the module's own path.
		names[".."] = true
		names[path.Base(pkgPath)] = true
	}
	spelled := g.mentionsOf(names)
	readers := map[string]bool{}
	for name := range names {
		maps.Copy(readers, written(spelled.tests, name, endsPath))
		maps.Copy(readers, written(spelled.code, name, endsPath))
	}
	return sortedKeys(readers)
}

// relativeDirs maps every package to its directory below the module root.
func (g PackageGraph) relativeDirs() map[string]string {
	out := make(map[string]string, len(g.packages))
	for pkgPath, pkg := range g.packages {
		if pkg.Dir == "" {
			continue
		}
		if rel, err := filepath.Rel(g.Root, pkg.Dir); err == nil {
			out[pkgPath] = filepath.ToSlash(rel)
		}
	}
	return out
}

// place returns the packages one file is an input of by where it is: the
// ones it is compiled into, and the ones whose tests it is within reach of.
func (g PackageGraph) place(file changedPath, dirs map[string]string) (built, read map[string]bool) {
	abs := filepath.Join(g.Root, filepath.FromSlash(file.rel))
	dir := path.Dir(file.rel)
	holder, fixture := fixtureHolder(file.rel)
	built, read = map[string]bool{}, map[string]bool{}
	for pkgPath, pkgDir := range dirs {
		pkg := g.packages[pkgPath]
		above := within(dir, pkgDir)
		switch {
		case slices.Contains(pkg.Inputs, abs), above && compiledBefore(pkg, pkgDir, file):
			built[pkgPath] = true
		case above, fixture && within(pkgDir, holder):
			read[pkgPath] = true
		}
	}
	return built, read
}

// isFixture reports a file that is a fixture by convention: one under a
// testdata directory, or one named as a golden file.
func isFixture(rel string) bool {
	_, ok := fixtureHolder(rel)
	return ok || strings.HasSuffix(rel, ".golden")
}

// compiledBefore reports a file the package does not list among its inputs
// and was nevertheless built from: a source file beside its Go files that this
// platform's build leaves out, or a file the change removed from a package
// that embeds. An embed pattern cannot be matched against a file that is gone,
// so every removed file at or below such a package counts.
func compiledBefore(pkg Package, pkgDir string, file changedPath) bool {
	if path.Dir(file.rel) == pkgDir && buildSource(path.Ext(file.rel)) {
		return true
	}
	return file.gone && pkg.Embeds
}

// within reports whether dir is the directory parent or lies below it.
func within(dir, parent string) bool {
	return parent == "." || dir == parent || strings.HasPrefix(dir, parent+"/")
}

// fixtureHolder returns the directory that holds the first testdata directory
// on a file's path.
func fixtureHolder(rel string) (string, bool) {
	before, _, found := strings.Cut("/"+path.Dir(rel)+"/", "/testdata/")
	if !found {
		return "", false
	}
	if holder := strings.TrimPrefix(before, "/"); holder != "" {
		return holder, true
	}
	return ".", true
}

// isModuleFile reports a file that decides which code the module's imports
// resolve to.
func isModuleFile(rel string) bool {
	return rel == "go.mod" || rel == "go.sum" || isWorkspaceFile(rel) || strings.HasPrefix(rel, "vendor/")
}

// isWorkspaceFile reports the files of a workspace, which can replace a module
// or add one to the build as a go.mod can. A workspace above the module
// reaches it too.
func isWorkspaceFile(name string) bool {
	return name == "go.work" || name == "go.work.sum"
}

// isPackageSource reports a Go file in a directory the go command builds from,
// which is what the Go-file seeding and the visibility check already answer
// for. A Go file under testdata is a fixture like any other.
func isPackageSource(rel string) bool {
	return strings.HasSuffix(rel, ".go") && !excludedByConvention(rel)
}

// buildSource reports the extensions the go command compiles beside Go files.
func buildSource(ext string) bool {
	switch ext {
	case ".s", ".S", ".sx", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
		".m", ".f", ".F", ".for", ".f90", ".swig", ".swigcxx", ".syso":
		return true
	}
	return false
}
