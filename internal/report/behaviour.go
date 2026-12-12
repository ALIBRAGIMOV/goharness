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
		Drift:    verify.RequirementDrift{Modified: []string{}, Removed: []string{}, Added: []string{}},
		Problems: []string{},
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
