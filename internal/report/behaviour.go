package report

import (
	"fmt"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/verify"
)

// Behaviour is what the run established about behaviour against protected
// requirements, and what it did not.
//
// The section is always present. A run that carried no requirement says so in
// Statement, because the commonest way to misread an ADMITTED is to take it for
// a statement about behaviour that nothing independent of the change checked.
type Behaviour struct {
	// Statement is one sentence on what the verdict rests on for behaviour.
	Statement string           `json:"statement"`
	Depth     string           `json:"depth,omitempty"`
	Summary   BehaviourSummary `json:"summary"`
	// Failures is the work: one record per violated requirement, each complete
	// on its own. An agent reads this before anything else in the section.
	Failures     []verify.BehaviourFailure   `json:"failures"`
	Requirements []verify.RequirementResult  `json:"requirements"`
	Bundles      []verify.RequirementBundle  `json:"bundles"`
	NotExercised []verify.RequirementSkipped `json:"notExercised"`
	Drift        verify.RequirementDrift     `json:"drift"`
	Problems     []string                    `json:"problems"`
	// BaseSuite is what the base revision's own tests, with the fixtures they
	// had there, said about the change's code. It is empty when the change
	// touched no test and no file a test reads, because the change's own
	// suite is then the base revision's. An entry in its Overturned list is a
	// test that passed before and fails on this code while the change's own
	// copy of the suite does not show it.
	BaseSuite verify.ExpectationsReport `json:"baseSuite"`
}

// BehaviourSummary counts the requirements by what became of them.
type BehaviourSummary struct {
	Exercised    int `json:"exercised"`
	Met          int `json:"met"`
	Violated     int `json:"violated"`
	Unverifiable int `json:"unverifiable"`
	NotExercised int `json:"notExercised"`
}

const noRequirements = "no protected behavioural requirement was supplied, so this verdict rests on the " +
	"repository's own tests and on static evidence, and says nothing about behaviour those tests do not assert"

func buildBehaviour(r verify.Result) Behaviour {
	out := Behaviour{
		Statement: noRequirements,
		Failures:  []verify.BehaviourFailure{}, Requirements: []verify.RequirementResult{},
		Bundles: []verify.RequirementBundle{}, NotExercised: []verify.RequirementSkipped{},
		Drift:     verify.RequirementDrift{Modified: []string{}, Removed: []string{}, Added: []string{}},
		Problems:  []string{},
		BaseSuite: verify.ExpectationsReport{Suites: []verify.SuiteReplay{}, Overturned: []verify.OverturnedTest{}},
	}
	if r.Expectations != nil {
		out.BaseSuite = *r.Expectations
	}
	report := r.Requirements
	if report == nil {
		return out
	}
	out.Depth = report.Depth
	out.Bundles = append(out.Bundles, report.Bundles...)
	out.NotExercised = append(out.NotExercised, report.NotExercised...)
	out.Problems = append(out.Problems, report.Problems...)
	out.Drift = verify.RequirementDrift{
		Modified: nonNil(report.Drift.Modified), Removed: nonNil(report.Drift.Removed), Added: nonNil(report.Drift.Added),
	}
	for _, res := range report.Results {
		out.Requirements = append(out.Requirements, res)
		out.Summary.Exercised++
		switch res.Status {
		case verify.StatusMet:
			out.Summary.Met++
		case verify.StatusViolated:
			out.Summary.Violated++
			if res.Failure != nil {
				out.Failures = append(out.Failures, *res.Failure)
			}
		default:
			out.Summary.Unverifiable++
		}
	}
	out.Summary.NotExercised = len(report.NotExercised)
	out.Statement = behaviourStatement(out.Summary)
	return out
}

func behaviourStatement(s BehaviourSummary) string {
	if s.Exercised == 0 {
		return fmt.Sprintf("the run carried protected requirements and the change reached none of them "+
			"(%d not exercised), so this verdict says nothing about them", s.NotExercised)
	}
	statement := fmt.Sprintf("%d protected requirement(s) exercised: %d met, %d violated, %d unverifiable",
		s.Exercised, s.Met, s.Violated, s.Unverifiable)
	if s.NotExercised > 0 {
		statement += fmt.Sprintf("; %d more were outside the change's reach and were not run", s.NotExercised)
	}
	return statement + "; a met requirement holds within the bounds recorded beside it and no further"
}

// maxStatement keeps one requirement to one line of a terminal.
const maxStatement = 96

func writeBehaviour(b *strings.Builder, p Palette, r verify.Result) {
	section := buildBehaviour(r)
	defer writeBaseSuite(b, p, section.BaseSuite)
	if r.Requirements == nil {
		fmt.Fprintf(b, "%s\n", p.dim("behaviour: "+section.Statement))
		return
	}
	fmt.Fprintf(b, "\nbehaviour (depth %s): %s\n", section.Depth, section.Statement)
	for _, bundle := range section.Bundles {
		fmt.Fprintf(b, "  %s\n", p.dim(fmt.Sprintf("bundle: %d requirement(s) from %s, %s, %s",
			bundle.Requirements, bundle.Location, bundle.Protection, shortDigest(bundle.Digest))))
	}
	for _, problem := range section.Problems {
		fmt.Fprintf(b, "  %s\n", p.warn("unusable: "+problem))
	}
	failures := map[string]verify.BehaviourFailure{}
	for _, failure := range section.Failures {
		failures[failure.Requirement] = failure
	}
	for _, res := range section.Requirements {
		writeRequirement(b, p, res, failures)
	}
	for _, skipped := range section.NotExercised {
		fmt.Fprintf(b, "  %s %s  %s\n", p.dim("not run     "), skipped.ID, p.dim(skipped.Reason))
	}
}

func writeRequirement(
	b *strings.Builder, p Palette, res verify.RequirementResult, failures map[string]verify.BehaviourFailure,
) {
	switch res.Status {
	case verify.StatusMet:
		fmt.Fprintf(b, "  %s %s  %s\n", p.good("met         "), res.ID, p.dim(metNote(res)))
	case verify.StatusViolated:
		fmt.Fprintf(b, "  %s %s  %s\n", p.bad("VIOLATED    "), res.ID, truncate(res.Statement, maxStatement))
		failure, recorded := failures[res.ID]
		if !recorded {
			return
		}
		for _, line := range failure.Observed[:min(len(failure.Observed), 3)] {
			fmt.Fprintf(b, "      observed: %s\n", line)
		}
		fmt.Fprintf(b, "      %s (%s)\n", res.Reason, failure.Classification)
		if failure.Input != nil {
			fmt.Fprintf(b, "      input:    %s\n", strings.Join(strings.Split(strings.TrimSpace(failure.Input.Content), "\n")[1:], " "))
		}
		fmt.Fprintf(b, "      repair:   %s\n", strings.Join(failure.Repair.Scope, ", "))
		fmt.Fprintf(b, "      replay:   %s\n", failure.Replay[0])
	default:
		fmt.Fprintf(b, "  %s %s  %s\n", p.warn("unverifiable"), res.ID, res.Reason)
	}
}

// maxOverturnedShown keeps a change that moved a whole suite readable; the
// JSON document carries every test.
const maxOverturnedShown = 12

// writeBaseSuite says what the base revision's tests made of the change, one
// line per package and one per overturned test.
func writeBaseSuite(b *strings.Builder, p Palette, suite verify.ExpectationsReport) {
	if len(suite.Suites) == 0 {
		return
	}
	fmt.Fprintf(b, "\nbase suite: the base revision's tests and fixtures, run against this change's code\n")
	for _, replay := range suite.Suites {
		fmt.Fprintf(b, "  %s  %s\n", replay.Package, p.dim(replayNote(replay)))
	}
	for i, o := range suite.Overturned {
		if i == maxOverturnedShown {
			fmt.Fprintf(b, "  %s\n", p.dim(fmt.Sprintf("and %d more overturned test(s) in behaviour.baseSuite.overturned",
				len(suite.Overturned)-maxOverturnedShown)))
			break
		}
		seen := "it reported nothing"
		if len(o.Observed) > 0 {
			seen = o.Observed[0]
		}
		fmt.Fprintf(b, "  %s %s in %s (%s by the change)  %s\n",
			p.warn("overturned  "), o.Test, o.File, o.Fate, truncate(seen, maxStatement))
	}
	if len(suite.Overturned) > 0 {
		fmt.Fprintf(b, "  %s\n", p.dim("an overturned test passed before the change and fails on its code; "+
			"confirm each was meant, since the change's own tests no longer say"))
	}
}

// replayNote is one package's replay in counts, leaving out the zeroes.
func replayNote(r verify.SuiteReplay) string {
	if r.Problem != "" && r.Replayed == 0 {
		return "not replayed: " + r.Problem
	}
	parts := []string{fmt.Sprintf("%d replayed, %d held", r.Replayed, r.Held)}
	for _, count := range []struct {
		n    int
		what string
	}{
		{r.Overturned, "overturned"},
		{r.Broken, "failing in the change's own suite too"},
		{r.FailingAtBase, "failing at the base revision too"},
		{r.Unsteady, "unsteady"},
		{r.Unconfirmed, "failed and not run again"},
		{r.Skipped, "skipped themselves and said nothing"},
		{len(r.NotCompiling), "no longer compile and were left out"},
	} {
		if count.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count.n, count.what))
		}
	}
	note := strings.Join(parts, ", ")
	if r.Problem != "" {
		note += "; " + r.Problem
	}
	return note
}

// metNote says what a met requirement's evidence is, in the words the bounds
// allow: runs that happened, inputs that were generated.
func metNote(res verify.RequirementResult) string {
	note := fmt.Sprintf("%s, %d run(s)", res.Assurance, res.Head.Runs)
	switch {
	case res.Bounds.Inputs > 0:
		note = fmt.Sprintf("%s, all %d input(s) of the declared domain", res.Assurance, res.Bounds.Inputs)
	case res.Bounds.Budget != "":
		note = fmt.Sprintf("%s, %s generated input(s) from %d seed(s)", res.Assurance, res.Bounds.Budget, res.Bounds.Workers)
	}
	if res.Transition != "" {
		note = res.Transition + "; " + note
	}
	if res.Protection == verify.ProtectionNone {
		note += "; stated by the change itself"
	}
	return note
}

func shortDigest(digest string) string {
	if len(digest) > 19 {
		return digest[:19]
	}
	return digest
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit-3] + "..."
}
