package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/admission"
	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// requirementRun judges a change against the protected behavioural
// requirements the run carries.
//
// It is the one place where the two halves meet: internal/evaluate says what
// each evaluator observed on each tree, and this decides what that means for
// the change. base is nil where the run has no base revision to ask.
type requirementRun struct {
	engine *Engine
	head   *target
	base   *target
}

// runRequirements is the producer for a run with no base revision: the
// candidate is judged on its own.
func (t *target) runRequirements(ctx context.Context) (checkResult, error) {
	if t.isBase {
		return checkResult{}, nil
	}
	return requirementRun{engine: t.engine, head: t}.run(ctx)
}

// runRequirements is the producer for a run with a base revision. An empty base
// tree, which is what a new module is compared against, holds nothing an
// evaluator could be built on and is treated as no base at all.
func (c *comparison) runRequirements(ctx context.Context) (checkResult, error) {
	run := requirementRun{engine: c.engine, head: c.head}
	if c.base.graph.Root != "" {
		run.base = c.base
	}
	return run.run(ctx)
}

// boundBundle is one copy of a bundle, what protects it, and the requirements
// it decides in this run.
type boundBundle struct {
	bundle requirement.Bundle
	info   RequirementBundle
	reqs   []requirement.Requirement
	// committed says the files live below requirement.Dir in the module, so a
	// finding can name one.
	committed bool
}

func (r requirementRun) run(ctx context.Context) (_ checkResult, err error) {
	effort := r.engine.Behaviour.effort(r.engine.Mode)
	report := &RequirementsReport{Depth: string(r.engine.Behaviour.depthFor(r.engine.Mode))}
	bundles, drift := r.resolve(report)

	scratch, err := os.MkdirTemp("", "goharness-evaluate-")
	if err != nil {
		return checkResult{}, fmt.Errorf("creating the evaluation scratch directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()
	session := &evaluate.Session{
		Runner: r.engine.Runner, Logger: r.engine.Logger, Scratch: scratch,
		GoVersion: cmp.Or(r.engine.GoVersion, tool.GoVersion()), Limit: int(r.engine.Concurrency),
	}

	result := checkResult{requirements: report}
	var unverified []string
	for i, bound := range bundles {
		selected := r.sel(bound, drift, report)
		outcomes, err := r.evaluate(ctx, session, bound, selected, effort, i)
		if err != nil {
			return checkResult{}, err
		}
		strengths, err := r.strengths(ctx, session, bound, outcomes, effort, i)
		if err != nil {
			return checkResult{}, err
		}
		for _, o := range outcomes {
			res := r.result(bound, o, effort)
			res.Strength = strengths[res.ID]
			report.Results = append(report.Results, res)
			switch res.Status {
			case StatusViolated:
				result.evidence = append(result.evidence, r.violation(bound, o.head.Requirement, res, o.verdict.rule))
			case StatusUnverifiable:
				unverified = append(unverified, res.ID+": "+res.Reason)
			case StatusMet:
				if weak, is := r.weakness(bound, o.head.Requirement, res.Strength); is {
					result.evidence = append(result.evidence, weak)
				}
			}
		}
		report.Bundles = append(report.Bundles, bound.info)
	}
	result.evidence = append(result.evidence, r.driftEvidence(bundles, drift)...)
	slices.SortFunc(report.Results, func(a, b RequirementResult) int { return strings.Compare(a.ID, b.ID) })
	result.unproducible = unverifiedRequirements(unverified, report.Problems, len(report.Results))
	return result, nil
}

// unverifiedRequirements turns what could not be decided into the gap it
// leaves. One entry carries all of it, because a claim names its missing
// evidence by kind and has one sentence in which to say why.
func unverifiedRequirements(unverified, problems []string, total int) []admission.Unproducible {
	if len(unverified) == 0 && len(problems) == 0 {
		return nil
	}
	var parts []string
	if len(problems) > 0 {
		parts = append(parts, strings.Join(problems, "; "))
	}
	if len(unverified) > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d requirement(s) could not be verified: %s",
			len(unverified), total, strings.Join(unverified, "; ")))
	}
	return []admission.Unproducible{{
		Kind:   admission.KindRequirements,
		Reason: strings.Join(parts, "; "),
		Remedy: "behaviour.requirements[] gives the reason for each; a requirement is repaired, or changed by its " +
			"owner in a commit before the change, and never dropped by the change it judges",
	}}
}

// resolve finds the copies of the requirements that bind this run and says
// what the change did to the committed ones.
//
// Three copies can exist. A directory named on the command line is outside the
// tree, so the change could not have written it. The base revision's copy of
// the committed directory predates the change. The working tree's copy is the
// change's own, and binds only for what it adds, or in full when an owner named
// its digest. A copy that cannot be read is a problem the run reports and never
// a smaller set of requirements.
func (r requirementRun) resolve(report *RequirementsReport) ([]boundBundle, requirement.Drift) {
	var bundles []boundBundle
	if dir := r.engine.Behaviour.Requirements; dir != "" {
		heldOut, err := loadHeldOut(dir)
		if err != nil {
			report.Problems = append(report.Problems, "the requirements in "+dir+" could not be read: "+err.Error())
		} else {
			bundles = append(bundles, boundBundle{
				bundle: heldOut, reqs: heldOut.Requirements,
				info: bundleInfo(heldOut, "flag", heldOut.Root, r.protectionOf(heldOut.Root)),
			})
		}
	}
	committed, drift := r.committed(report)
	bundles = append(bundles, committed...)
	report.Drift = RequirementDrift{
		Modified: nonNilStrings(drift.Modified), Removed: nonNilStrings(drift.Removed), Added: nonNilStrings(drift.Added),
	}
	report.Problems = append(report.Problems, duplicateIDs(bundles)...)
	report.Problems = nonNilStrings(report.Problems)
	report.NotExercised = []RequirementSkipped{}
	return bundles, drift
}

// protectionOf says what a directory named on the command line is worth. It is
// held out only when it lies outside the repository under judgement; one
// inside it is a directory the change could have written, and calling that
// held out would put the strongest label on the weakest copy.
func (r requirementRun) protectionOf(dir string) string {
	for _, root := range []string{r.engine.GitRoot, r.head.root} {
		if root == "" {
			continue
		}
		if rel, err := filepath.Rel(root, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return ProtectionNone
		}
	}
	return ProtectionHeldOut
}

// committed resolves the copies of the directory the repository itself keeps.
func (r requirementRun) committed(report *RequirementsReport) ([]boundBundle, requirement.Drift) {
	problem := func(where string, err error) {
		report.Problems = append(report.Problems,
			"the requirements committed at "+where+" could not be read: "+err.Error())
	}
	proposed, hasProposed, err := loadCommitted(r.head)
	if err != nil && !errors.Is(err, requirement.ErrEmpty) {
		problem("the working tree", err)
		return nil, requirement.Drift{}
	}
	stated := err == nil
	location := requirement.Dir
	if r.base == nil {
		if !stated {
			problem("the working tree", err)
		}
		if !hasProposed {
			return nil, requirement.Drift{}
		}
		return []boundBundle{{
			bundle: proposed, reqs: proposed.Requirements, committed: true,
			info: bundleInfo(proposed, "working tree", location, ProtectionNone),
		}}, requirement.Drift{}
	}
	binding, hasBinding, err := loadCommitted(r.base)
	if err != nil {
		problem("the base revision", err)
		return nil, requirement.Drift{}
	}
	// A tree whose directory states nothing has, against a base revision that
	// stated something, removed it: the base copy goes on judging and the
	// removal is reported. Against a base that stated nothing either, it is a
	// directory that was meant to hold requirements and holds none.
	if !stated && !hasBinding {
		problem("the working tree", requirement.ErrEmpty)
		return nil, requirement.Drift{}
	}
	approved := r.engine.Behaviour.Approved
	switch {
	case approved != "" && approved == proposed.Digest():
		return []boundBundle{{
			bundle: proposed, reqs: proposed.Requirements, committed: true,
			info: bundleInfo(proposed, "working tree", location, ProtectionApproved),
		}}, requirement.Drift{}
	case approved != "":
		report.Problems = append(report.Problems, "--approve-requirements names "+approved+
			", and the working tree's requirements are "+proposed.Digest()+"; nothing was approved")
	}
	if !hasBinding && !hasProposed {
		return nil, requirement.Drift{}
	}
	drift := requirement.Compare(binding, proposed)
	var out []boundBundle
	if hasBinding {
		out = append(out, boundBundle{
			bundle: binding, reqs: binding.Requirements, committed: true,
			info: bundleInfo(binding, "base revision", location+" at "+r.engine.Revisions.Base, ProtectionBase),
		})
	}
	if added := addedRequirements(binding, proposed, drift); len(added) > 0 {
		info := bundleInfo(proposed, "working tree", location, ProtectionNone)
		info.Requirements = len(added)
		out = append(out, boundBundle{bundle: proposed, reqs: added, committed: true, info: info})
	}
	return out, drift
}

// addedRequirements are the requirements a change brings with it: the ones in
// files the base revision does not hold, under IDs it does not use. They bind,
// since stating more can only make a change harder to admit, and they are
// reported as the change's own.
func addedRequirements(binding, proposed requirement.Bundle, drift requirement.Drift) []requirement.Requirement {
	var out []requirement.Requirement
	for _, req := range proposed.Requirements {
		if _, taken := binding.Lookup(req.ID); taken || !slices.Contains(drift.Added, req.File) {
			continue
		}
		out = append(out, req)
	}
	return out
}

func duplicateIDs(bundles []boundBundle) []string {
	seen := map[string]string{}
	var problems []string
	for _, b := range bundles {
		for _, req := range b.reqs {
			if earlier, dup := seen[req.ID]; dup {
				problems = append(problems, "requirement "+req.ID+" is stated by two bundles ("+
					earlier+" and "+b.info.Origin+"); an ID has to name one statement before it can be judged")
			}
			seen[req.ID] = b.info.Origin
		}
	}
	return problems
}

func bundleInfo(b requirement.Bundle, origin, location, protection string) RequirementBundle {
	return RequirementBundle{
		Origin: origin, Location: location, Digest: b.Digest(),
		Protection: protection, Requirements: len(b.Requirements),
	}
}

func loadHeldOut(dir string) (_ requirement.Bundle, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return requirement.Bundle{}, fmt.Errorf("resolving %s: %w", dir, err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		abs = resolved
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return requirement.Bundle{}, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return requirement.Load(root.FS(), abs)
}

// loadCommitted reads the repository's own requirement directory out of one
// tree, through that tree's boundary.
func loadCommitted(t *target) (requirement.Bundle, bool, error) {
	if _, err := fs.Stat(t.tree.FS(), requirement.Dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return requirement.Bundle{}, false, nil
		}
		return requirement.Bundle{}, false, err
	}
	sub, err := fs.Sub(t.tree.FS(), requirement.Dir)
	if err != nil {
		return requirement.Bundle{}, false, err
	}
	bundle, err := requirement.Load(sub, filepath.Join(t.root, filepath.FromSlash(requirement.Dir)))
	return bundle, err == nil, err
}

// sel returns the requirements of one bundle this change has to answer for,
// and records the rest as not exercised.
//
// A held-out bundle and the change's own additions are always exercised: the
// first was handed to this run on purpose and the second is the change. A
// committed requirement is exercised when the change reaches the package it
// judges, by an edit or through an import, and also when the change touched the
// requirement's own files, where the reason to look is the edit itself.
func (r requirementRun) sel(bound boundBundle, drift requirement.Drift, report *RequirementsReport) []requirement.Requirement {
	if bound.info.Protection != ProtectionBase && bound.info.Protection != ProtectionApproved {
		return bound.reqs
	}
	touched := slices.Concat(drift.Modified, drift.Removed)
	var out []requirement.Requirement
	for _, req := range bound.reqs {
		target := targetOf(req)
		pkg := path.Join(r.head.modulePath, target)
		_, _, known := r.head.graph.DirAndName(pkg)
		if !known || slices.Contains(r.head.testPackages, pkg) || slices.Contains(touched, req.File) {
			out = append(out, req)
			continue
		}
		report.NotExercised = append(report.NotExercised, RequirementSkipped{
			ID: req.ID, Target: target,
			Reason: "the change does not reach " + target + ", by an edit or through an import",
		})
	}
	return out
}

// targetOf is the module directory a requirement judges: the program a
// standalone evaluator drives, or the package a linked one joins.
func targetOf(req requirement.Requirement) string {
	if req.Standalone() {
		return req.Subject
	}
	return req.Dir
}

// observed is one requirement's outcome on the candidate, on the base revision
// where there was one, and what the two come to.
type observed struct {
	head    evaluate.Outcome
	base    *evaluate.Outcome
	verdict judgement
}

// evaluate runs one bundle's selected requirements on the candidate and then
// on the base revision.
//
// The base revision goes second because it has one more thing to answer: an
// input that breaks the candidate is replayed there, which is what tells a
// defect the change introduced from one it failed to repair. Only a
// requirement declared a fix searches the base revision for a failure of its
// own, since it is the only one whose verdict depends on finding it.
func (r requirementRun) evaluate(
	ctx context.Context, session *evaluate.Session, bound boundBundle,
	reqs []requirement.Requirement, e effort, index int,
) ([]observed, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	spend := evaluate.Effort{Repeats: e.repeats, Budget: e.budget, Workers: e.workers, Race: true}
	subject := evaluate.Subject{
		Label: fmt.Sprintf("head-%d", index), Root: r.head.root, Files: r.head.tree.FS(),
	}
	if r.base != nil {
		subject.BaselineRoot = r.base.root
	}
	heads, err := session.Evaluate(ctx, bound.bundle, reqs, subject, spend)
	if err != nil {
		return nil, err
	}
	out := make([]observed, len(heads))
	for i, head := range heads {
		out[i] = observed{head: head}
	}
	if r.base != nil {
		spend.Recorded = map[string][]evaluate.Input{}
		for _, head := range heads {
			if cx := head.Counterexample; cx != nil {
				spend.Recorded[head.Requirement.ID] = []evaluate.Input{{Name: path.Base(cx.File), Content: cx.Content}}
			}
		}
		spend.Explore = func(req requirement.Requirement) bool { return req.Change == requirement.ChangeFix }
		bases, err := session.Evaluate(ctx, bound.bundle, reqs, evaluate.Subject{
			Label: fmt.Sprintf("base-%d", index), Root: r.base.root, Files: r.base.tree.FS(),
			BaselineRoot: r.base.root,
		}, spend)
		if err != nil {
			return nil, err
		}
		for i := range bases {
			out[i].base = &bases[i]
		}
	}
	for i := range out {
		out[i].verdict = judge(out[i].head.Requirement, out[i].head, out[i].base)
	}
	return out, nil
}

// result renders one judged requirement for the report.
func (r requirementRun) result(bound boundBundle, o observed, e effort) RequirementResult {
	req := o.head.Requirement
	res := RequirementResult{
		ID: req.ID, Statement: req.Statement, Source: req.Source, Change: string(req.Change),
		Evaluator: req.Location(), Function: req.Func, Kind: string(req.Kind),
		Mode: "linked", Target: targetOf(req), Protection: bound.info.Protection,
		Status: o.verdict.status, Reason: o.verdict.reason, Transition: o.verdict.transition,
		Head: observation(o.head), Bounds: boundsOf(o.head, e),
	}
	if req.Standalone() {
		res.Mode = "standalone"
	}
	if o.base != nil {
		base := observation(*o.base)
		res.Base = &base
	}
	switch res.Status {
	case StatusMet:
		res.Assurance = AssuranceObserved
		switch {
		case o.head.Exhausted > 0:
			res.Assurance = AssuranceExhaustive
		case o.head.Explored != nil:
			res.Assurance = AssuranceSampled
		}
	case StatusViolated:
		res.Failure = r.failure(bound, o, res)
	}
	return res
}

func observation(o evaluate.Outcome) Observation {
	return Observation{State: string(o.State), Runs: o.Runs, Failures: o.Failures, Class: string(o.Class)}
}

func boundsOf(head evaluate.Outcome, e effort) RequirementBounds {
	bounds := RequirementBounds{
		Repeats: e.repeats, Race: head.Race,
		TimeoutSeconds: timeoutSeconds(cmp.Or(head.Requirement.Timeout, evaluate.DefaultTimeout)),
	}
	if head.Requirement.Kind == requirement.KindFuzz {
		bounds.Repeats = 1
	}
	if head.Exhausted > 0 {
		bounds.Repeats, bounds.Inputs = 2, head.Exhausted
		parts := make([]string, 0, len(head.Requirement.Domain))
		for _, r := range head.Requirement.Domain {
			parts = append(parts, fmt.Sprintf("%s=%d..%d", r.Name, r.Low, r.High))
		}
		bounds.Domain = strings.Join(parts, " ")
	}
	if explored := head.Explored; explored != nil {
		bounds.Budget, bounds.Workers, bounds.Seeds = explored.Budget, explored.Workers, explored.Seeds
		bounds.Incomplete = explored.Incomplete
		// The count is the one asked for, once the search has finished it,
		// and not the one the engine printed: for one count budget the
		// engine's figure moves by a few from run to run with where its last
		// progress line fell. A search cut short, by its time bound or by an
		// input that broke the evaluator, ran a number two runs do not agree
		// on, so none is stated.
		budget, err := requirement.ParseBudget(explored.Budget)
		if err == nil && budget.Reproducible() && !explored.Incomplete && head.State == evaluate.Passed {
			bounds.Executions = int64(budget.Executions) * int64(len(explored.Seeds))
		}
	}
	return bounds
}

// violation is the finding a requirement the candidate breaks is reported as.
// Its identity is the requirement: what the evaluator printed moves with the
// input it was given, and the requirement that was broken does not.
func (r requirementRun) violation(
	bound boundBundle, req requirement.Requirement, res RequirementResult, rule string,
) evidence.Evidence {
	// A finding is placed in the tree only where the evaluator is in the tree.
	// A held-out evaluator's line belongs to a file the reader of the report
	// does not have, so it is left out with the file; the failure record names
	// the evaluator and its bundle.
	file, line := "", 0
	if bound.committed {
		file, line = path.Join(requirement.Dir, req.File), req.Line
	}
	seen := res.Reason
	if res.Failure != nil && len(res.Failure.Observed) > 0 {
		seen = res.Failure.Observed[0] + " (" + res.Reason + ")"
	}
	e := r.head.newEvidence(rule, "go test -overlay", tool.GoVersion(), evidence.SeverityError,
		file, line, 0, path.Join(r.head.modulePath, targetOf(req)),
		"requirement "+req.ID+" is not met: "+seen)
	e.Identity = rule + " " + req.ID
	return r.engine.Policy.Decorate(e)
}

// driftEvidence reports each committed requirement file the change rewrote or
// removed. Added files are not findings: they are the change proposing more.
func (r requirementRun) driftEvidence(bundles []boundBundle, drift requirement.Drift) []evidence.Evidence {
	var binding requirement.Bundle
	for _, b := range bundles {
		if b.info.Protection == ProtectionBase {
			binding = b.bundle
		}
	}
	report := func(file, verb string) evidence.Evidence {
		declares := ""
		if ids := binding.DeclaredIn(file); len(ids) > 0 {
			declares = ", which states " + strings.Join(ids, ", ")
		}
		e := r.head.newEvidence(policy.RuleRequirementEdited, "goharness", r.engine.Version,
			evidence.SeverityError, path.Join(requirement.Dir, file), 0, 0, "",
			"the change "+verb+" the protected requirement file "+file+declares+
				"; the base revision's copy judged this change, and the edit takes effect only once its owner "+
				"approves the new bytes with --approve-requirements")
		e.Identity = policy.RuleRequirementEdited + " " + file
		return r.engine.Policy.Decorate(e)
	}
	out := make([]evidence.Evidence, 0, len(drift.Modified)+len(drift.Removed))
	for _, file := range drift.Modified {
		out = append(out, report(file, "rewrites"))
	}
	for _, file := range drift.Removed {
		out = append(out, report(file, "removes"))
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// strengthMutants bounds how many wrong versions of the changed code each
// evaluator is shown. Every one is a build, and the question being asked, can
// this evaluator tell wrong from right at all, is answered by a handful.
const strengthMutants = 24

// strengths shows each requirement that is met deliberately wrong versions of
// the code the change wrote in the package it judges, and counts how many its
// evaluator rejected.
//
// A requirement that passes on the candidate has said the candidate is right.
// This asks the complementary question, whether it would have said so of
// anything: an evaluator that also passes on every mutant asserts too little
// to have been evidence. It runs only on an exhaustive run with a base
// revision, because it needs to know what the change wrote and costs a build
// per mutant.
func (r requirementRun) strengths(
	ctx context.Context, session *evaluate.Session, bound boundBundle, outcomes []observed, e effort, index int,
) (map[string]*EvaluatorStrength, error) {
	out := map[string]*EvaluatorStrength{}
	if !e.exhaustive || r.base == nil {
		return out, nil
	}
	met := map[string][]requirement.Requirement{}
	for _, o := range outcomes {
		if req := o.head.Requirement; o.verdict.status == StatusMet && !req.Standalone() {
			met[req.Dir] = append(met[req.Dir], req)
		}
	}
	if len(met) == 0 {
		return out, nil
	}
	targets, err := analyze.ChangedFunctions(ctx, r.base.tree.FS(), r.head.tree.FS(), r.head.changed)
	if err != nil {
		return nil, err
	}
	set, err := analyze.GenerateMutants(ctx, r.head.tree.FS(), targets, analyze.MutantOptions{Limit: strengthMutants})
	if err != nil {
		return nil, err
	}
	for i, mutant := range set.Mutants {
		reqs := met[mutant.Package]
		if len(reqs) == 0 {
			continue
		}
		source := filepath.Join(session.Scratch, fmt.Sprintf("wrong-%d-%03d.go", index, i))
		if err := os.WriteFile(source, mutant.Source, 0o600); err != nil {
			return nil, fmt.Errorf("writing a wrong version of %s: %w", mutant.File, err)
		}
		seen, err := session.Evaluate(ctx, bound.bundle, reqs, evaluate.Subject{
			Label: fmt.Sprintf("wrong-%d-%03d", index, i), Root: r.head.root, Files: r.head.tree.FS(),
			Replace: map[string]string{mutant.File: source},
		}, evaluate.Effort{Repeats: 1})
		if err != nil {
			return nil, err
		}
		for _, o := range seen {
			tally(out, o)
		}
	}
	return out, nil
}

func tally(strengths map[string]*EvaluatorStrength, o evaluate.Outcome) {
	s := strengths[o.Requirement.ID]
	if s == nil {
		s = &EvaluatorStrength{}
		strengths[o.Requirement.ID] = s
	}
	s.Mutants++
	switch o.State {
	case evaluate.Failed, evaluate.Intermittent:
		s.Noticed++
	case evaluate.Passed:
		s.Survived++
	default:
		s.Unbuilt++
	}
}

// weakness is the advice an evaluator earns by passing on every wrong version
// it was shown.
func (r requirementRun) weakness(
	bound boundBundle, req requirement.Requirement, s *EvaluatorStrength,
) (evidence.Evidence, bool) {
	if s == nil || s.Noticed > 0 || s.Survived == 0 {
		return evidence.Evidence{}, false
	}
	file := ""
	if bound.committed {
		file = path.Join(requirement.Dir, req.File)
	}
	e := r.head.newEvidence(policy.RuleRequirementWeak, "go test -overlay", tool.GoVersion(),
		evidence.SeverityWarning, file, req.Line, 0, path.Join(r.head.modulePath, targetOf(req)),
		fmt.Sprintf("requirement %s is met, and its evaluator also passed on all %d deliberately wrong version(s) "+
			"of the code this change wrote in %s; it may assert too little to tell them apart",
			req.ID, s.Survived, targetOf(req)))
	e.Identity = policy.RuleRequirementWeak + " " + req.ID
	return r.engine.Policy.Decorate(e), true
}
