// Package requirement reads protected behavioural requirements.
//
// A requirement is a Go test or fuzz function that an owner marked with
// goharness directives. The function is the evaluator, its doc comment is the
// statement, and the directives say where it came from and what the change is
// expected to do to it. A bundle is a directory of such files with the fixtures
// and support packages they need. Nothing here runs anything: the package turns
// files into values and says how two copies of a bundle differ.
package requirement

import (
	"cmp"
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
	"time"
)

// Dir is where a repository keeps the requirements it commits, relative to the
// module root. The go command never builds from a directory whose name begins
// with a dot, so the evaluators are compiled only by the gate, against the tree
// it is judging.
const Dir = ".goharness/requirements"

const directivePrefix = "//goharness:"

// Change says what the change under judgement is expected to do to one
// requirement, which decides what the base revision has to show.
type Change string

// Expected changes.
const (
	// ChangeAny asks only that the candidate satisfy the requirement.
	ChangeAny Change = ""
	// ChangeFix asks that the base revision fail it and the candidate pass it.
	ChangeFix Change = "fix"
	// ChangeRefactor asks that both pass it and print the same observations.
	ChangeRefactor Change = "refactor"
	// ChangeFeature expects nothing of the base revision, which may not even
	// build the evaluator.
	ChangeFeature Change = "feature"
)

// Kind is how an evaluator explores: one scenario, or generated inputs.
type Kind string

// Evaluator kinds, decided by the function's name.
const (
	KindTest Kind = "test"
	KindFuzz Kind = "fuzz"
)

// Requirement is one protected behavioural requirement.
type Requirement struct {
	ID string
	// Statement is the evaluator's doc comment without its directives: the
	// behaviour in words, which is what a failure is reported against.
	Statement string
	// Source is where the requirement came from: an issue, a specification, a
	// consumer.
	Source string
	Change Change
	// Dir is the evaluator's package directory inside the bundle, slash
	// separated, "." at its root. Without a subject it is also the module
	// directory the evaluator is compiled into.
	Dir  string
	File string
	Line int
	Func string
	Kind Kind
	// Package is the package clause of the evaluator's file.
	Package string
	// Subject is the module-relative directory of a main package. An evaluator
	// that names one is built on its own, links none of the candidate's code,
	// and drives the built program from outside.
	Subject string
	// Budget is how many generated inputs a fuzz evaluator asks for; the zero
	// value takes the run's default.
	Budget Budget
	// Timeout bounds one run of the evaluator; zero takes the run's default.
	Timeout time.Duration
	// Domain declares the finite set of inputs a fuzz evaluator's property is
	// stated over: a closed range for each integer argument. An evaluator that
	// declares one is run on every input of the set instead of on a sample.
	Domain []Range
}

// Range is the closed range of values one argument of an exhaustive evaluator
// takes.
type Range struct {
	Name string
	Low  int64
	High int64
}

// Exhaustive reports an evaluator whose property is checked on every input of
// a declared domain.
func (r Requirement) Exhaustive() bool { return len(r.Domain) > 0 }

// Standalone reports an evaluator that runs in its own process, outside the
// candidate.
func (r Requirement) Standalone() bool { return r.Subject != "" }

// Location is the evaluator's position inside the bundle.
func (r Requirement) Location() string {
	return r.File + ":" + strconv.Itoa(r.Line)
}

// File is one file of a bundle and the digest of its bytes.
type File struct {
	Path string
	Sum  string
}

// Bundle is one copy of a set of requirements.
type Bundle struct {
	// Root is the directory the files can be opened from. It is what a build
	// overlay points at, so it has to outlive the run that reads the bundle.
	Root         string
	Files        []File
	Requirements []Requirement
	// mains names, by directory, a test file that declares TestMain.
	mains map[string]string
}

// Digest identifies the exact bytes of a bundle: every file's path and content.
// Two copies with the same digest state the same requirements.
func (b Bundle) Digest() string {
	sum := sha256.New()
	for _, f := range b.Files {
		sum.Write([]byte(f.Path + "\x00" + f.Sum + "\n"))
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

// Lookup finds a requirement by ID.
func (b Bundle) Lookup(id string) (Requirement, bool) {
	for _, r := range b.Requirements {
		if r.ID == id {
			return r, true
		}
	}
	return Requirement{}, false
}

// GoFiles lists the bundle's Go files, evaluators and support code alike.
func (b Bundle) GoFiles() []string {
	var out []string
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, ".go") {
			out = append(out, f.Path)
		}
	}
	return out
}

// Fixtures lists the files below dir that are not Go source: what an evaluator
// in that package reads at run time.
func (b Bundle) Fixtures(dir string) []string {
	var out []string
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, ".go") {
			continue
		}
		if dir == "." || strings.HasPrefix(f.Path, dir+"/") {
			out = append(out, f.Path)
		}
	}
	return out
}

// Load reads a bundle from fsys, whose root is the bundle's root directory on
// disk.
//
// A bundle that cannot be read in full is an error and never a smaller bundle:
// a requirement dropped because its directive was misspelt would be a
// requirement nobody enforces and nobody misses.
func Load(fsys fs.FS, root string) (Bundle, error) {
	bundle := Bundle{Root: root, mains: map[string]string{}}
	err := fs.WalkDir(fsys, ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		sum := sha256.Sum256(src)
		bundle.Files = append(bundle.Files, File{Path: name, Sum: hex.EncodeToString(sum[:])})
		if !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		found, declaresMain, err := parseEvaluators(name, src)
		if err != nil {
			return err
		}
		if declaresMain {
			bundle.mains[path.Dir(name)] = name
		}
		bundle.Requirements = append(bundle.Requirements, found...)
		return nil
	})
	if err != nil {
		return Bundle{}, err
	}
	slices.SortFunc(bundle.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(bundle.Requirements, func(a, b Requirement) int { return strings.Compare(a.ID, b.ID) })
	if err := bundle.validate(); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}

// ErrEmpty reports a bundle that states no requirement. It is never what the
// person who pointed a run at it meant, and a run that accepted it would report
// that it carried requirements while holding the change to none.
var ErrEmpty = errors.New("the bundle states no requirement: no Test or Fuzz function in it carries a " +
	directivePrefix + "requirement directive")

// validate holds the properties a bundle needs as a whole: it states something,
// every ID names one evaluator, and a package is either linked into the
// candidate or built on its own, never both, because the two are different
// binaries.
//
// A package linked into the candidate may not declare TestMain. The function
// is where a run's result is confirmed to have come from the test framework
// and not from the code under judgement, and a binary has room for one.
func (b Bundle) validate() error {
	if len(b.Requirements) == 0 {
		return ErrEmpty
	}
	standalone := map[string]bool{}
	for i, r := range b.Requirements {
		if i > 0 && b.Requirements[i-1].ID == r.ID {
			return fmt.Errorf("requirement %s is declared twice: %s and %s",
				r.ID, b.Requirements[i-1].Location(), r.Location())
		}
		if mode, seen := standalone[r.Dir]; seen && mode != r.Standalone() {
			return fmt.Errorf("%s mixes evaluators that name a subject with evaluators that do not; "+
				"a package is built one way", r.Dir)
		}
		standalone[r.Dir] = r.Standalone()
		if file, declared := b.mains[r.Dir]; declared && !r.Standalone() {
			return fmt.Errorf("%s declares TestMain in a package that is linked into the code it judges, "+
				"where goharness supplies that function; move the setup into the evaluators, or build the "+
				"package on its own with %ssubject", file, directivePrefix)
		}
	}
	return nil
}

// parseEvaluators reads one test file: the requirements it states, and whether
// it declares TestMain.
func parseEvaluators(name string, src []byte) (out []Requirement, declaresMain bool, err error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, false, fmt.Errorf("parsing %s: %w", name, err)
	}
	attached := map[*ast.CommentGroup]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == "TestMain" {
			declaresMain = true
		}
		if !ok || fn.Doc == nil {
			continue
		}
		attached[fn.Doc] = true
		directives := directivesOf(fn.Doc)
		if len(directives) == 0 {
			continue
		}
		req := Requirement{
			Statement: strings.Join(strings.Fields(fn.Doc.Text()), " "),
			Dir:       path.Dir(name), File: name,
			Line: fset.Position(fn.Pos()).Line, Func: fn.Name.Name, Package: file.Name.Name,
		}
		if err := fill(&req, fn, directives); err != nil {
			return nil, false, fmt.Errorf("%s: %w", req.Location(), err)
		}
		out = append(out, req)
	}
	// A directive in a comment that documents no function states nothing, and
	// the usual cause is one blank line. Silence here would turn a requirement
	// into a comment without anyone having decided that.
	for _, group := range file.Comments {
		if attached[group] || len(directivesOf(group)) == 0 {
			continue
		}
		return nil, false, fmt.Errorf("%s:%d: goharness directives are not attached to a function; "+
			"a doc comment ends at the first blank line", name, fset.Position(group.Pos()).Line)
	}
	return out, declaresMain, nil
}

type directive struct{ name, value string }

func directivesOf(doc *ast.CommentGroup) []directive {
	var out []directive
	for _, comment := range doc.List {
		body, ok := strings.CutPrefix(comment.Text, directivePrefix)
		if !ok {
			continue
		}
		name, value, _ := strings.Cut(body, " ")
		out = append(out, directive{name: name, value: strings.TrimSpace(value)})
	}
	return out
}

// fill applies an evaluator's directives. It is a function rather than a method
// so that Requirement keeps one receiver kind: callers hold it by value.
func fill(req *Requirement, fn *ast.FuncDecl, directives []directive) error {
	kind, ok := kindOf(fn)
	if !ok {
		return fmt.Errorf("%s carries goharness directives but is not a top-level Test or Fuzz function", fn.Name.Name)
	}
	req.Kind = kind
	for _, d := range directives {
		if err := apply(req, d); err != nil {
			return err
		}
	}
	if req.ID == "" {
		return fmt.Errorf("%s carries goharness directives but no %srequirement ID", fn.Name.Name, directivePrefix)
	}
	if req.Statement == "" {
		return fmt.Errorf("requirement %s has no statement: the doc comment has to say what must hold", req.ID)
	}
	if !req.Budget.IsZero() && req.Kind != KindFuzz {
		return fmt.Errorf("requirement %s sets a budget, which only a Fuzz evaluator can spend", req.ID)
	}
	if req.Exhaustive() && req.Kind != KindFuzz {
		return fmt.Errorf("requirement %s declares a domain, which only a Fuzz evaluator can be run over", req.ID)
	}
	return nil
}

func kindOf(fn *ast.FuncDecl) (Kind, bool) {
	if fn.Recv != nil {
		return "", false
	}
	switch {
	case strings.HasPrefix(fn.Name.Name, "Test"):
		return KindTest, true
	case strings.HasPrefix(fn.Name.Name, "Fuzz"):
		return KindFuzz, true
	default:
		return "", false
	}
}

func apply(req *Requirement, d directive) error {
	if d.value == "" {
		return fmt.Errorf("%s%s needs a value", directivePrefix, d.name)
	}
	switch d.name {
	case "requirement":
		if !validID(d.value) {
			return fmt.Errorf("requirement ID %q must be letters, digits, dots, dashes or underscores", d.value)
		}
		req.ID = d.value
	case "source":
		req.Source = d.value
	case "change":
		change := Change(d.value)
		if change != ChangeFix && change != ChangeRefactor && change != ChangeFeature {
			return fmt.Errorf("unknown change %q: use fix, refactor or feature", d.value)
		}
		req.Change = change
	case "subject":
		subject := path.Clean(d.value)
		if path.IsAbs(subject) || subject == ".." || strings.HasPrefix(subject, "../") {
			return fmt.Errorf("subject %q must be a directory inside the module", d.value)
		}
		req.Subject = subject
	case "budget":
		budget, err := ParseBudget(d.value)
		if err != nil {
			return err
		}
		req.Budget = budget
	case "domain":
		domain, err := parseDomain(d.value)
		if err != nil {
			return err
		}
		req.Domain = append(req.Domain, domain...)
	case "timeout":
		timeout, err := time.ParseDuration(d.value)
		if err != nil || timeout <= 0 {
			return fmt.Errorf("timeout %q must be a positive duration", d.value)
		}
		req.Timeout = timeout
	default:
		return fmt.Errorf("unknown directive %s%s", directivePrefix, d.name)
	}
	return nil
}

// parseDomain reads "name=low..high" entries separated by spaces.
func parseDomain(text string) ([]Range, error) {
	var out []Range
	for entry := range strings.FieldsSeq(text) {
		name, bounds, ok := strings.Cut(entry, "=")
		low, high, ranged := strings.Cut(bounds, "..")
		if !ok || !ranged || name == "" {
			return nil, fmt.Errorf("domain entry %q must be name=low..high", entry)
		}
		lo, errLow := strconv.ParseInt(low, 10, 64)
		hi, errHigh := strconv.ParseInt(high, 10, 64)
		if errLow != nil || errHigh != nil || lo > hi {
			return nil, fmt.Errorf("domain entry %q must be name=low..high with low not above high", entry)
		}
		out = append(out, Range{Name: name, Low: lo, High: hi})
	}
	return out, nil
}

// validID holds an ID to what survives a file name, a -run pattern and a shell
// argument unquoted.
func validID(id string) bool {
	for i, r := range id {
		letter := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if !letter && (i == 0 || !strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return id != ""
}

// Budget bounds an exploration: a number of generated inputs, which two runs
// spend identically, or a wall-clock duration, which they do not. The zero
// value is no exploration at all.
type Budget struct {
	Executions int
	Duration   time.Duration
}

// ErrBudget reports a budget that is neither a count nor a duration.
var ErrBudget = errors.New("a budget is a count of generated inputs such as 5000x, or a duration such as 30s")

// ParseBudget reads the two forms go test accepts for -fuzztime.
func ParseBudget(text string) (Budget, error) {
	if text == "0" {
		return Budget{}, nil
	}
	if count, ok := strings.CutSuffix(text, "x"); ok {
		n, err := strconv.Atoi(count)
		if err != nil || n < 0 {
			return Budget{}, fmt.Errorf("budget %q: %w", text, ErrBudget)
		}
		return Budget{Executions: n}, nil
	}
	duration, err := time.ParseDuration(text)
	if err != nil || duration < 0 {
		return Budget{}, fmt.Errorf("budget %q: %w", text, ErrBudget)
	}
	return Budget{Duration: duration}, nil
}

// IsZero reports a budget that asks for no exploration.
func (b Budget) IsZero() bool { return b.Executions == 0 && b.Duration == 0 }

// Reproducible reports a budget two runs spend on the same inputs.
func (b Budget) Reproducible() bool { return b.Duration == 0 }

// String is the form ParseBudget reads back.
func (b Budget) String() string {
	switch {
	case b.Executions > 0:
		return strconv.Itoa(b.Executions) + "x"
	case b.Duration > 0:
		return b.Duration.String()
	default:
		return "0"
	}
}

// Drift is how a proposed copy of a bundle differs from the copy that binds.
type Drift struct {
	Modified []string
	Removed  []string
	Added    []string
}

// Empty reports two copies that hold the same files.
func (d Drift) Empty() bool {
	return len(d.Modified) == 0 && len(d.Removed) == 0 && len(d.Added) == 0
}

// Compare lists the files a proposed copy changed, dropped and brought in. It
// works on files because a helper or a fixture decides what an evaluator
// concludes as surely as the evaluator's own text does.
func Compare(binding, proposed Bundle) Drift {
	var drift Drift
	have := map[string]string{}
	for _, f := range proposed.Files {
		have[f.Path] = f.Sum
	}
	bound := map[string]bool{}
	for _, f := range binding.Files {
		bound[f.Path] = true
		sum, present := have[f.Path]
		switch {
		case !present:
			drift.Removed = append(drift.Removed, f.Path)
		case sum != f.Sum:
			drift.Modified = append(drift.Modified, f.Path)
		}
	}
	for _, f := range proposed.Files {
		if !bound[f.Path] {
			drift.Added = append(drift.Added, f.Path)
		}
	}
	return drift
}

// DeclaredIn lists the IDs of the requirements whose evaluators live in one
// file, in ID order.
func (b Bundle) DeclaredIn(file string) []string {
	var out []string
	for _, r := range b.Requirements {
		if r.File == file {
			out = append(out, r.ID)
		}
	}
	return out
}

// Package is the requirements one evaluator binary decides.
type Package struct {
	Dir          string
	Subject      string
	Requirements []Requirement
}

// Packages groups requirements by the binary that runs them: an evaluator
// package directory, and for evaluators that drive a program, the program.
func Packages(reqs []Requirement) []Package {
	var out []Package
	for _, r := range reqs {
		i := slices.IndexFunc(out, func(p Package) bool { return p.Dir == r.Dir && p.Subject == r.Subject })
		if i < 0 {
			out = append(out, Package{Dir: r.Dir, Subject: r.Subject})
			i = len(out) - 1
		}
		out[i].Requirements = append(out[i].Requirements, r)
	}
	slices.SortFunc(out, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Dir, b.Dir), strings.Compare(a.Subject, b.Subject))
	})
	return out
}
