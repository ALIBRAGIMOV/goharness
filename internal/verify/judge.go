package verify

import (
	"fmt"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evaluate"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

// Requirement statuses. A requirement is met, violated, or could not be
// verified; there is no fourth state in which it is assumed to hold.
const (
	StatusMet          = "met"
	StatusViolated     = "violated"
	StatusUnverifiable = "unverifiable"
)

// Transitions name what the change did to a requirement, read from the same
// evaluator at both revisions.
const (
	TransitionFixed     = "fixed"
	TransitionHeld      = "held"
	TransitionNew       = "new"
	TransitionRegressed = "regressed"
	TransitionUnmet     = "unmet"
)

// judgement is what one requirement comes to once both revisions have answered.
type judgement struct {
	status     string
	transition string
	reason     string
	// rule is the finding a violation is reported under.
	rule string
}

// judge decides one requirement from what its evaluator observed on the
// candidate and, where there was a base revision to ask, on that.
//
// The candidate's outcome decides whether the requirement holds. The base
// revision's decides two other things: what the change did, and whether a
// requirement that declares what it expects of the change got it. A fix has to
// have failed before, or passing now shows nothing about the defect; a refactor
// has to have passed before and said the same things, or it is not one.
func judge(req requirement.Requirement, head evaluate.Outcome, base *evaluate.Outcome) judgement {
	switch head.State {
	case evaluate.Passed:
		return judgePassing(req, head, base)
	case evaluate.Failed:
		return judgement{
			status: StatusViolated, rule: policy.RuleRequirementViolated,
			transition: failingTransition(base),
			reason:     frequency(head) + atBaseNote(base),
		}
	case evaluate.Intermittent:
		return judgeIntermittent(head, base)
	case evaluate.Unbuilt:
		return unverifiable("its evaluator does not build against the candidate: " + compilerLine(head.Detail))
	case evaluate.Skipped, evaluate.Absent:
		return unverifiable(head.Detail)
	case evaluate.Unconfirmed:
		return unverifiable("its evaluator's process printed a passing result that the test framework did not " +
			"report: the code under judgement wrote to the evaluator's output, or ended the process before the " +
			"tests had finished")
	default:
		return unverifiable("its evaluator reported nothing the run could read")
	}
}

// compilerLine is the first line of a failed build that names a position,
// which is the error; the line before it names the package. A build that
// failed without one is quoted from its start.
func compilerLine(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, ".go:") {
			return strings.TrimSpace(line)
		}
	}
	return firstLine(output)
}

func unverifiable(reason string) judgement {
	return judgement{status: StatusUnverifiable, reason: reason}
}

// judgeIntermittent decides an evaluator that passed some runs and failed
// others on one build of the candidate.
//
// A run that failed observed the requirement being broken, and the base
// revision says whether that is the evaluator or the change: an evaluator that
// gave one answer every time there is a steady instrument, so the unsteadiness
// arrived with the candidate. One that wavers there too, or that had no base to
// be asked on, cannot say whose fault its answer is, and a change is never
// rejected on an instrument nobody could calibrate.
func judgeIntermittent(head evaluate.Outcome, base *evaluate.Outcome) judgement {
	if base != nil && (base.State == evaluate.Passed || base.State == evaluate.Failed) {
		return judgement{
			status: StatusViolated, rule: policy.RuleRequirementViolated,
			transition: failingTransition(base),
			reason:     frequency(head) + atBaseNote(base),
		}
	}
	return unverifiable(frequency(head) + ", and nothing steadier is known about the evaluator: " +
		"it passed and failed on one build, with no base revision that answered the same way every time")
}

func judgePassing(req requirement.Requirement, head evaluate.Outcome, base *evaluate.Outcome) judgement {
	switch req.Change {
	case requirement.ChangeFix:
		return judgeFix(base)
	case requirement.ChangeRefactor:
		return judgeRefactor(head, base)
	case requirement.ChangeAny, requirement.ChangeFeature:
		return judgement{status: StatusMet, transition: passingTransition(base)}
	default:
		return judgement{status: StatusMet, transition: passingTransition(base)}
	}
}

func judgeFix(base *evaluate.Outcome) judgement {
	switch {
	case base == nil:
		return unverifiable("it is declared a fix, and there was no base revision to show the defect on")
	case base.State == evaluate.Failed:
		return judgement{status: StatusMet, transition: TransitionFixed}
	case base.State == evaluate.Passed:
		return unverifiable("it is declared a fix, but the base revision already satisfies it, " +
			"so passing now says nothing about the defect")
	case base.State == evaluate.Unbuilt:
		return unverifiable("it is declared a fix, but its evaluator does not build at the base revision, " +
			"so it never showed the defect; a requirement on API the base lacks is a feature")
	default:
		return unverifiable("it is declared a fix, but the base revision gave no steady failure to repair (" +
			string(base.State) + ")")
	}
}

func judgeRefactor(head evaluate.Outcome, base *evaluate.Outcome) judgement {
	switch {
	case base == nil:
		return unverifiable("it is declared a refactor, and there was no base revision to preserve the behaviour of")
	case base.State != evaluate.Passed:
		return unverifiable("it is declared a refactor, but the base revision does not satisfy it (" +
			string(base.State) + "), so there is no approved behaviour to preserve")
	case base.Transcript != head.Transcript:
		return judgement{
			status: StatusViolated, rule: policy.RuleBehaviourChanged, transition: TransitionHeld,
			reason: "its evaluator passed at both revisions and logged different observations: " +
				firstDifference(base.Transcript, head.Transcript),
		}
	default:
		return judgement{status: StatusMet, transition: TransitionHeld}
	}
}

func passingTransition(base *evaluate.Outcome) string {
	switch {
	case base == nil:
		return ""
	case base.State == evaluate.Passed:
		return TransitionHeld
	case base.State == evaluate.Unbuilt, base.State == evaluate.Absent:
		return TransitionNew
	default:
		return TransitionFixed
	}
}

func failingTransition(base *evaluate.Outcome) string {
	switch {
	case base == nil:
		return ""
	case base.State == evaluate.Passed:
		return TransitionRegressed
	default:
		return TransitionUnmet
	}
}

// frequency says how often an evaluator failed, which for a scenario that
// depends on scheduling is part of the observation.
func frequency(o evaluate.Outcome) string {
	if o.Counterexample != nil {
		return "a generated input breaks it"
	}
	return fmt.Sprintf("failed %d of %d run(s) on the candidate", o.Failures, o.Runs)
}

func atBaseNote(base *evaluate.Outcome) string {
	switch {
	case base == nil:
		return ""
	case base.State == evaluate.Passed:
		return "; it passed at the base revision, so the change introduced the failure"
	case base.State == evaluate.Failed:
		return "; it fails at the base revision as well, so the defect predates the change and is not repaired"
	default:
		return "; at the base revision it was " + string(base.State)
	}
}

// firstDifference names the first line two transcripts disagree on, which is
// enough to tell a reader where to look without printing both.
func firstDifference(base, head string) string {
	before, after := strings.Split(base, "\n"), strings.Split(head, "\n")
	for i := range max(len(before), len(after)) {
		was, now := lineAt(before, i), lineAt(after, i)
		if was != now {
			return fmt.Sprintf("line %d was %q and is now %q", i+1, strings.TrimSpace(was), strings.TrimSpace(now))
		}
	}
	return "the transcripts differ"
}

func lineAt(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return ""
}
