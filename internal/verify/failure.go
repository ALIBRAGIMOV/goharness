package verify

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/change"
	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// ClassBehaviourChanged is the classification of a refactor guard that passed
// at both revisions and observed different behaviour at each.
const ClassBehaviourChanged = "behaviour-changed"

// failure assembles the record of one violated requirement.
//
// The record is the hand-off. Whoever repairs the defect, a person or an
// agent, starts from this and not from the investigation that produced it: the
// statement, what happened instead, the input if there is one, the revisions,
// and the one command that shows it again.
func (r requirementRun) failure(bound boundBundle, o observed, res RequirementResult) *BehaviourFailure {
	req := o.head.Requirement
	failure := &BehaviourFailure{
		Schema: FailureSchemaID, Requirement: req.ID, Statement: req.Statement, Source: req.Source,
		Provenance: FailureProvenance{
			Origin: bound.info.Origin, Location: bound.info.Location, BundleDigest: bound.info.Digest,
			Protection: bound.info.Protection, Evaluator: req.Location(), Function: req.Func,
		},
		Classification: cmp.Or(string(o.head.Class), ClassBehaviourChanged),
		Expected:       req.Statement,
		Observed:       observedOr(o.head.Observed, o.verdict.reason),
		Boundary:       targetOf(req),
		Frequency:      frequency(o.head),
		Base:           FailureRevision{Revision: r.engine.Revisions.Base, Outcome: "not evaluated"},
		Candidate: FailureRevision{
			Revision: r.engine.Revisions.Head, ChangeDigest: r.changeDigest(), Outcome: string(o.head.State),
		},
		Toolchain: FailureToolchain{
			Go: cmp.Or(r.engine.GoVersion, tool.GoVersion()), OS: runtime.GOOS, Arch: runtime.GOARCH, Race: o.head.Race,
		},
		Bounds: res.Bounds,
		Repair: repairFor(req, o.head, r.head.changed, bound),
	}
	if o.base != nil {
		failure.Base.Outcome = string(o.base.State)
	}
	if cx := o.head.Counterexample; cx != nil {
		failure.Input = &FailureInput{File: cx.File, Content: cx.Content, Seed: cx.Seed}
	}
	failure.Replay = replayFor(req, o.head)
	failure.Regression = regressionFor(req, o.head, bound)
	return failure
}

// replayFor gives the command that repeats a failure, and then the same thing
// with nothing but the go command for a reader who has the evaluator in hand.
func replayFor(req requirement.Requirement, head evaluate.Outcome) []string {
	out := []string{"goharness replay --requirement " + req.ID + " REPORT.json"}
	if req.Standalone() {
		return append(out, "by hand: build ./"+req.Subject+", set "+evaluate.EnvSubject+
			" to the binary, and run `go test -run '^"+req.Func+"$'` in the evaluator's directory")
	}
	pkg := "./" + req.Dir
	if req.Dir == "." {
		pkg = "."
	}
	run := "go test -race -run '^" + req.Func + "$' -count=" + strconv.Itoa(max(1, head.Runs)) + " " + pkg
	if cx := head.Counterexample; cx != nil {
		run = "go test -race -run '^" + req.Func + "/" + path.Base(cx.File) + "$' " + pkg
	}
	return append(out, "by hand: with the regression files in place, `"+run+"`")
}

// regressionFor names the files that turn the failure into an ordinary
// regression test: the evaluator, and the generated input where there is one.
func regressionFor(req requirement.Requirement, head evaluate.Outcome, bound boundBundle) []RegressionFile {
	if req.Standalone() {
		return []RegressionFile{}
	}
	files := []RegressionFile{{
		Path: path.Join(req.Dir, path.Base(req.File)),
		From: path.Join(bound.info.Location, req.File),
	}}
	if cx := head.Counterexample; cx != nil {
		files = append(files, RegressionFile{Path: path.Join(req.Dir, cx.File), Content: cx.Content})
	}
	return files
}

// repairFor bounds a repair to the code under the requirement, and says what
// each kind of failure asks for.
//
// The scope is the files the change edited in the package the requirement
// judges, because that is where a regression came from; where the change edited
// none of them the package itself is the scope. The requirement is never in it.
func repairFor(req requirement.Requirement, head evaluate.Outcome, changed []string, bound boundBundle) FailureRepair {
	target := targetOf(req)
	var scope []string
	for _, rel := range changed {
		if path.Dir(rel) == target && !strings.HasSuffix(rel, "_test.go") {
			scope = append(scope, rel)
		}
	}
	if len(scope) == 0 {
		scope = []string{target + "/"}
	}
	guidance := map[evaluate.Class]string{
		evaluate.ClassAssertion:      "The code does not do what the statement says. Change the implementation until the evaluator passes.",
		evaluate.ClassCounterexample: "The recorded input breaks the property. Repair the code for the class of input, not for this one value: the search runs again from the same seed and finds the next one.",
		evaluate.ClassPanic:          "The code panics under the scenario. Repair the cause of the panic; recovering from it to pass is not a repair.",
		evaluate.ClassDataRace:       "Two goroutines reach the same memory without synchronisation. The observed lines name both accesses.",
		evaluate.ClassDeadlock:       "Every goroutine in the scenario is blocked and none can wake another. Look for a wait that nothing ends: a missing cancellation case, send or close.",
		evaluate.ClassTimeout:        "The scenario did not finish inside its bound. Look for a loop or a wait that does not observe cancellation.",
	}[head.Class]
	if guidance == "" {
		guidance = "The evaluator passed at both revisions and logged different observations. Restore the earlier behaviour, " +
			"or have the owner state that this change is not a refactor of it."
	}
	protection := " The requirement is not part of the repair: this run judged the copy at " + bound.info.Location +
		" (" + bound.info.Protection + "), and an edit to it changes nothing here."
	return FailureRepair{Scope: scope, Guidance: guidance + protection}
}

// changeDigest identifies the bytes of the change under judgement, so a failure
// recorded on uncommitted work names the work and not only the commit under
// it. A file that cannot be read contributes its path alone: the digest is an
// identity for a reader, and never evidence.
func (r requirementRun) changeDigest() string {
	sum := sha256.New()
	entries := slices.Clone(r.engine.ChangedEntries)
	slices.SortFunc(entries, func(a, b change.Entry) int { return strings.Compare(a.Path, b.Path) })
	for _, entry := range entries {
		sum.Write([]byte(entry.Path + "\x00"))
		if content, err := r.head.tree.ReadFile(entry.Path); err == nil {
			sum.Write(content)
		}
		sum.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

// observedOr is what the evaluator said, or the judgement's own reason where
// the evaluator passed and the failure is in the comparison.
func observedOr(lines []string, reason string) []string {
	if len(lines) > 0 {
		return lines
	}
	return []string{reason}
}
