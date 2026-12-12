package evaluate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// binary is an evaluator as built for one subject, or the reason there is none.
type binary struct {
	path string
	race bool
	// problem is why the evaluator could not be built against this subject. It
	// is an observation about the subject, not a fault of the run.
	problem string
	// env is what the evaluator is told about the programs it drives.
	env []string
	// token is the value the binary's own TestMain writes beside its exit
	// code. It is empty for a binary that holds none of the candidate's code,
	// which has nobody in it to answer in the framework's place.
	token string
}

// program is a subject's main package built to an executable, or the reason
// there is none.
type program struct {
	path    string
	problem string
}

// Environment names a standalone evaluator reads to find the program it
// drives. They carry no goharness prefix because every variable with that
// prefix is withheld from the processes a run starts.
const (
	EnvSubject  = "HARNESS_SUBJECT"
	EnvBaseline = "HARNESS_BASELINE"
)

func (s *Session) build(
	ctx context.Context, bundle requirement.Bundle, pkg requirement.Package, subject Subject, effort Effort,
) (binary, error) {
	if pkg.Subject != "" {
		return s.buildStandalone(ctx, bundle, pkg, subject)
	}
	return s.buildLinked(ctx, bundle, pkg, subject, effort)
}

// buildLinked compiles an evaluator into the subject's own package, through an
// overlay that brings in the bundle and leaves the subject's test files out.
func (s *Session) buildLinked(
	ctx context.Context, bundle requirement.Bundle, pkg requirement.Package, subject Subject, effort Effort,
) (binary, error) {
	dir, err := s.dir(subject.Label, "build", pkg.Dir)
	if err != nil {
		return binary{}, err
	}
	replacements, err := linkOverlay(bundle, subject)
	if err != nil {
		return binary{}, err
	}
	token, err := confirmingMain(dir, subject, pkg, replacements)
	if err != nil {
		return binary{}, err
	}
	overlay, err := tool.OverlayPath(dir, replacements)
	if err != nil {
		return binary{}, err
	}
	build := tool.TestBuild{
		Dir: subject.Root, Package: "./" + pkg.Dir, Overlay: overlay,
		Output: filepath.Join(dir, "evaluator.test"),
		Race:   effort.Race, Fuzz: hasFuzz(pkg.Requirements),
	}
	built, err := tool.BuildTestBinary(ctx, s.Runner, build)
	if errors.Is(err, tool.ErrRaceUnsupported) {
		build.Race = false
		built, err = tool.BuildTestBinary(ctx, s.Runner, build)
	}
	// The value is compiled in from here on. The file that spelled it out is
	// beside the binary the candidate's code is about to run from, and is
	// removed before that code runs.
	if err = errors.Join(err, os.Remove(filepath.Join(dir, confirmFile))); err != nil {
		return binary{}, err
	}
	if !built.Built {
		return binary{problem: built.Problem}, nil
	}
	return binary{path: build.Output, race: build.Race, token: token}, nil
}

// confirmFile is the generated file that holds an evaluator binary's TestMain.
// It exists only in a build overlay.
const confirmFile = "zz_goharness_confirm_test.go"

// confirmPrefix starts the line the generated TestMain writes.
const confirmPrefix = "goharness:confirm "

// confirmingMain adds a TestMain to the evaluator's binary that writes, after
// the test framework has finished, the exit code it reached beside a value
// made up for this build, and returns that value.
//
// A linked evaluator shares its process with the code it judges, and that code
// can write to the same output and can leave before any test runs. A result
// line is therefore something the candidate could have printed. What it cannot
// print is a value that is in no file, no argument and no variable it was
// given, so a pass counts only when this line stands behind it. The caller
// removes the generated file once the build is done. The value does exist
// inside the binary, and code that reads its own executable to find it is
// outside what a shared process can exclude; an evaluator that names a subject
// runs the candidate in another process and is not exposed to that.
func confirmingMain(dir string, subject Subject, pkg requirement.Package, replacements map[string]string) (string, error) {
	token := rand.Text()
	source := strings.NewReplacer(
		"PACKAGE", strings.TrimSuffix(pkg.Requirements[0].Package, "_test")+"_test",
		"LINE", confirmPrefix+token,
	).Replace(confirmSource)
	if err := writeInto(dir, confirmFile, []byte(source)); err != nil {
		return "", err
	}
	replacements[filepath.Join(subject.Root, filepath.FromSlash(pkg.Dir), confirmFile)] = filepath.Join(dir, confirmFile)
	return token, nil
}

// confirmSource is the generated file. It is in the external test package, so
// that it compiles beside evaluators written in either package and beside
// whatever the candidate's own files declare.
const confirmSource = `// Code generated by goharness for one evaluation. DO NOT EDIT.

package PACKAGE

import (
	"flag"
	"os"
	"strconv"
	"testing"
)

func TestMain(m *testing.M) {
	code := m.Run()
	// A fuzzing engine runs this binary again as its workers, and a worker
	// finishing is not the run finishing.
	if worker := flag.Lookup("test.fuzzworker"); worker == nil || worker.Value.String() != "true" {
		os.Stdout.WriteString("\nLINE " + strconv.Itoa(code) + "\n")
	}
	os.Exit(code)
}
`

// confirmed takes the generated TestMain's line out of a process's output and
// reports whether it was there with an exit code of zero. A binary with no
// token has no such line to wait for.
func (b binary) confirmed(stdout string) (rest string, ok bool) {
	if b.token == "" {
		return stdout, true
	}
	before, line, found := strings.CutLast(stdout, "\n"+confirmPrefix+b.token+" ")
	if !found {
		return stdout, false
	}
	code, after, _ := strings.Cut(line, "\n")
	// The line was written on a fresh line of its own, so the newline before
	// it is its own too unless output ended exactly there.
	return strings.TrimSuffix(before, "\n") + "\n" + after, code == "0"
}

// linkOverlay maps every Go file of the bundle onto the subject, hides the
// subject's own test files in each package an evaluator joins, and applies the
// subject's substitutions.
//
// Hiding is what keeps an evaluator independent. A test file is compiled into
// the same binary as the evaluator, so one the candidate wrote could define the
// TestMain, run code before any test does, or declare the helper the evaluator
// meant to bring. None of them is the code under judgement.
func linkOverlay(bundle requirement.Bundle, subject Subject) (map[string]string, error) {
	replacements := map[string]string{}
	joined := map[string]bool{}
	provided := map[string]bool{}
	for _, req := range bundle.Requirements {
		if !req.Standalone() {
			joined[req.Dir] = true
		}
	}
	for _, rel := range bundle.GoFiles() {
		provided[rel] = true
		replacements[filepath.Join(subject.Root, filepath.FromSlash(rel))] =
			filepath.Join(bundle.Root, filepath.FromSlash(rel))
	}
	for dir := range joined {
		entries, err := fs.ReadDir(subject.Files, dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("listing %s in the tree under evaluation: %w", dir, err)
		}
		for _, entry := range entries {
			rel := path.Join(dir, entry.Name())
			if entry.IsDir() || !strings.HasSuffix(rel, "_test.go") || provided[rel] {
				continue
			}
			replacements[filepath.Join(subject.Root, filepath.FromSlash(rel))] = ""
		}
	}
	for rel, replacement := range subject.Replace {
		replacements[filepath.Join(subject.Root, filepath.FromSlash(rel))] = replacement
	}
	return replacements, nil
}

// buildStandalone compiles an evaluator as a module of its own, with nothing of
// the candidate in it, and builds the programs it will drive.
//
// The evaluator's module requires nothing, so it can import the standard
// library and its own directory and nothing else. That is the property being
// bought: the process that decides the outcome contains no line the author of
// the change wrote.
func (s *Session) buildStandalone(
	ctx context.Context, bundle requirement.Bundle, pkg requirement.Package, subject Subject,
) (binary, error) {
	built, err := s.standaloneEvaluator(ctx, bundle, pkg)
	if err != nil || built.problem != "" {
		return built, err
	}
	under, err := s.program(ctx, subject.Root, subject.Label, pkg.Subject, subject.Replace)
	if err != nil {
		return binary{}, err
	}
	if under.problem != "" {
		return binary{problem: "the program " + pkg.Subject + " does not build: " + under.problem}, nil
	}
	built.env = []string{EnvSubject + "=" + under.path}
	if subject.BaselineRoot == "" {
		return built, nil
	}
	baseline, err := s.program(ctx, subject.BaselineRoot, "baseline", pkg.Subject, nil)
	if err != nil {
		return binary{}, err
	}
	// A baseline that does not build is absent, and the evaluator decides what
	// an absent baseline means for what it checks.
	if baseline.problem == "" {
		built.env = append(built.env, EnvBaseline+"="+baseline.path)
	}
	return built, nil
}

func (s *Session) standaloneEvaluator(
	ctx context.Context, bundle requirement.Bundle, pkg requirement.Package,
) (binary, error) {
	dir, err := s.dir("standalone", pkg.Dir)
	if err != nil {
		return binary{}, err
	}
	output := filepath.Join(dir, "evaluator.test")
	if _, statErr := os.Stat(output); statErr == nil {
		return binary{path: output}, nil
	}
	module, err := s.dir("standalone", pkg.Dir, "module")
	if err != nil {
		return binary{}, err
	}
	for _, f := range bundle.Files {
		rel, inside := strings.CutPrefix(f.Path, pkg.Dir+"/")
		if !inside && pkg.Dir != "." {
			continue
		}
		if pkg.Dir == "." {
			rel = f.Path
		}
		if err := copyInto(module, filepath.FromSlash(rel), filepath.Join(bundle.Root, filepath.FromSlash(f.Path))); err != nil {
			return binary{}, err
		}
	}
	goMod := "module goharness.invalid/requirement\n\ngo " + languageVersion(s.GoVersion) + "\n"
	if err := writeInto(module, "go.mod", []byte(goMod)); err != nil {
		return binary{}, err
	}
	built, err := tool.BuildTestBinary(ctx, s.Runner, tool.TestBuild{
		Dir: module, Package: ".", Output: output, Fuzz: hasFuzz(pkg.Requirements),
	})
	if err != nil {
		return binary{}, err
	}
	if !built.Built {
		return binary{problem: "the evaluator does not build on its own (it may import only the standard " +
			"library and its own directory): " + built.Problem}, nil
	}
	return binary{path: output}, nil
}

// program builds one main package of one tree, once per session.
func (s *Session) program(
	ctx context.Context, root, label, pkgDir string, replace map[string]string,
) (program, error) {
	key := label + "\x00" + pkgDir
	if built, known := s.programs[key]; known {
		return built, nil
	}
	dir, err := s.dir(label, "program", pkgDir)
	if err != nil {
		return program{}, err
	}
	overlay := ""
	if len(replace) > 0 {
		replacements := make(map[string]string, len(replace))
		for rel, replacement := range replace {
			replacements[filepath.Join(root, filepath.FromSlash(rel))] = replacement
		}
		if overlay, err = tool.OverlayPath(dir, replacements); err != nil {
			return program{}, err
		}
	}
	output := filepath.Join(dir, "program")
	built, err := tool.BuildProgram(ctx, s.Runner, root, "./"+pkgDir, overlay, output)
	if err != nil {
		return program{}, err
	}
	result := program{path: output}
	if !built.Built {
		result = program{problem: built.Problem}
	}
	if s.programs == nil {
		s.programs = map[string]program{}
	}
	s.programs[key] = result
	return result, nil
}

// languageVersion turns "go1.27.3" into the "1.27" a go.mod directive takes.
func languageVersion(goVersion string) string {
	version := strings.TrimPrefix(goVersion, "go")
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return "1.25"
	}
	return parts[0] + "." + parts[1]
}

// dir creates and returns a scratch directory for one purpose.
func (s *Session) dir(parts ...string) (string, error) {
	elems := make([]string, 0, len(parts)+1)
	elems = append(elems, s.Scratch)
	for _, part := range parts {
		elems = append(elems, filepath.FromSlash(strings.ReplaceAll(part, "..", "__")))
	}
	dir := filepath.Join(elems...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("creating evaluation scratch directory: %w", err)
	}
	return dir, nil
}

// copyInto copies one file to a path below dir, through a boundary opened at
// dir, so a name taken from a bundle can never place a file outside it.
func copyInto(dir, rel, from string) error {
	src, err := os.ReadFile(from)
	if err != nil {
		return fmt.Errorf("reading %s: %w", from, err)
	}
	return writeInto(dir, rel, src)
}

// writeInto writes content to a path below dir through a boundary opened at
// dir.
func writeInto(dir, rel string, content []byte) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if parent := filepath.Dir(rel); parent != "." {
		if err := root.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("creating %s in %s: %w", parent, dir, err)
		}
	}
	if err := root.WriteFile(rel, content, 0o600); err != nil {
		return fmt.Errorf("writing %s in %s: %w", rel, dir, err)
	}
	return nil
}
