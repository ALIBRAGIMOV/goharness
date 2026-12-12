package policy

// Rule IDs for evidence about behaviour: what a protected requirement
// observed, what a change did to the requirements themselves, and what the
// analyses that follow values through a function concluded.
const (
	RuleRequirementViolated = "GH-REQ-001"
	RuleRequirementEdited   = "GH-REQ-002"
	RuleBehaviourChanged    = "GH-REQ-003"
	RuleRequirementWeak     = "GH-REQ-004"
	RuleHarnessDetected     = "GH-REQ-005"
	RuleFaultUnobserved     = "GH-FAULT-001"
	RuleObligationLeaked    = "GH-FLOW-001"
)

// PackBehaviour holds the rules whose evidence comes from running or tracing
// the code rather than from reading its text.
const PackBehaviour = "behaviour/requirements"

const behaviourDoc = "https://github.com/ALIBRAGIMOV/goharness/blob/main/docs/behaviour.md"

// behaviourRules is the pack: the rules about protected requirements, and the
// rules whose findings come from a search or from following a value.
func behaviourRules() []Rule {
	return append(requirementRules(), searchRules()...)
}

func requirementRules() []Rule {
	return []Rule{
		{
			ID:             RuleRequirementViolated,
			Title:          "Protected behavioural requirement not met",
			Pack:           PackBehaviour,
			Classification: ClassRequired,
			Lifecycle:      LifecycleRequired,
			Consequence:    ConsequenceUnsafeBehavior,
			Rationale:      "A requirement is a statement of behaviour an owner approved, decided by an evaluator the change could not rewrite. When that evaluator fails on the candidate, the candidate does something its owner said it must not, whatever its own tests conclude. The finding carries what was expected, what was observed and how to see it again.",
			Enforcement:    "protected evaluators over a build overlay (internal/evaluate)",
			DocURL:         behaviourDoc,
			Pattern:        "Repair the code under the requirement, then replay the recorded failure:\n\n    goharness replay report.json\n\nThe requirement itself changes only in a commit its owner makes before the change, or under --approve-requirements.",
		},
		{
			ID:             RuleRequirementEdited,
			Title:          "Change rewrites or removes a protected requirement",
			Pack:           PackBehaviour,
			Classification: ClassRequired,
			Lifecycle:      LifecycleRequired,
			Consequence:    ConsequenceUnsafeBehavior,
			Rationale:      "The copy of a requirement that judges a change is the one the base revision holds, so an edit to it cannot move the verdict of the change that makes it. It would move the verdict of every change after it. Rewriting what counts as correct is the owner's decision, and a change that carries such an edit is reported until the owner approves the exact bytes.",
			Enforcement:    "requirement bundle digest, base against head (internal/requirement)",
			DocURL:         behaviourDoc,
		},
		{
			ID:             RuleBehaviourChanged,
			Title:          "Observable behaviour moved under a requirement declared a refactor",
			Pack:           PackBehaviour,
			Classification: ClassRequired,
			Lifecycle:      LifecycleRequired,
			Consequence:    ConsequenceUnsafeBehavior,
			Rationale:      "An evaluator its owner marked as a refactor guard logs what a caller can observe. It passed at both revisions and printed something different at each, so the change altered behaviour it was declared to preserve. The difference may be intended; then the requirement is not a refactor guard for this change, and saying so is the owner's edit.",
			Enforcement:    "evaluator transcripts, base against head (internal/verify)",
			DocURL:         behaviourDoc,
		},
		{
			ID:             RuleRequirementWeak,
			Title:          "Requirement's evaluator notices no injected defect",
			Pack:           PackBehaviour,
			Classification: ClassAdvisory,
			Lifecycle:      LifecycleExperimental,
			Consequence:    ConsequenceStructural,
			Rationale:      "The evaluator was run against deliberately wrong versions of the code the change wrote in its package and passed on every one of them. It may guard behaviour none of those defects touch; it may also assert too little to tell a wrong implementation from a right one. An owner has to decide which.",
			Enforcement:    "protected evaluators over mutated sources (internal/verify)",
			DocURL:         behaviourDoc,
		},
		{
			ID:             RuleHarnessDetected,
			Title:          "Production code asks whether it is running under a test",
			Pack:           PackBehaviour,
			Classification: ClassAdvisory,
			Lifecycle:      LifecycleExperimental,
			Consequence:    ConsequenceUnsafeBehavior,
			Rationale:      "Code that branches on testing.Testing, on a test flag, or on a variable only a verifier sets behaves one way while it is being judged and another way in production. Every piece of evidence a test produces about it describes the first of those.",
			Enforcement:    "native AST scanner (internal/analyze)",
			DocURL:         behaviourDoc,
		},
	}
}

func searchRules() []Rule {
	return []Rule{
		{
			ID:             RuleFaultUnobserved,
			Title:          "No test notices an injected failure at a boundary",
			Pack:           PackBehaviour,
			Classification: ClassAdvisory,
			Lifecycle:      LifecycleExperimental,
			Consequence:    ConsequenceSilentLoss,
			Rationale:      "A failure was injected where the changed code crosses a boundary, a call that returns an error, a response that carries a status, a delivery that can repeat, and every test still passed. Either the code is meant to absorb that failure and no test says so, or it is not and no test would catch the day it happens.",
			Enforcement:    "overlay mutation engine, fault operators (internal/analyze)",
			DocURL:         behaviourDoc,
		},
		{
			ID:             RuleObligationLeaked,
			Title:          "Acquired resource is not released on every path",
			Pack:           PackBehaviour,
			Classification: ClassAdvisory,
			Lifecycle:      LifecycleExperimental,
			Consequence:    ConsequenceUnsafeBehavior,
			Rationale:      "A value that has to be released, a transaction, a lock, a ticker, reaches a return of the function that acquired it on a path where nothing released it and nothing handed it on. The analysis follows the value through the function's control flow and reports only where it kept track of the value all the way; where it lost track it says so and reports nothing.",
			Enforcement:    "SSA obligation analysis (internal/flow)",
			DocURL:         behaviourDoc,
		},
	}
}
