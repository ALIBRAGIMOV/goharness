// Package admission holds the claims-based admission model: the quality
// dimensions a change is judged on, the evidence obligations each dimension
// needs, the risk profile that decides which dimensions apply, and the decision
// rule that turns claims into a verdict.
//
// There is no aggregate score anywhere in this package. The verdict is a pure
// conjunction over claims, so a failure in one dimension can never be
// compensated by strength in another.
package admission

import (
	"slices"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
)

// Dimension is one axis a change is judged on.
type Dimension string

// The fourteen quality dimensions.
const (
	DimRequirements      Dimension = "requirements-compliance"
	DimCorrectness       Dimension = "correctness"
	DimSimplicity        Dimension = "simplicity"
	DimMaintainability   Dimension = "maintainability"
	DimArchitecture      Dimension = "architecture"
	DimReuse             Dimension = "appropriate-reuse"
	DimConcurrencySafety Dimension = "concurrency-safety"
	DimBoundedResources  Dimension = "bounded-resources"
	DimReliability       Dimension = "reliability"
	DimTestEffectiveness Dimension = "test-effectiveness"
	DimPerformance       Dimension = "performance"
	DimSecurity          Dimension = "security"
	DimOperability       Dimension = "operability"
	DimPolicyIntegrity   Dimension = "policy-integrity"
)

// Dimensions returns every dimension in report order.
func Dimensions() []Dimension {
	return []Dimension{
		DimRequirements, DimCorrectness, DimSimplicity, DimMaintainability,
		DimArchitecture, DimReuse, DimConcurrencySafety, DimBoundedResources,
		DimReliability, DimTestEffectiveness, DimPerformance, DimSecurity,
		DimOperability, DimPolicyIntegrity,
	}
}

// ClaimState is the outcome of one quality claim.
type ClaimState string

// The four claim states.
const (
	ClaimPass          ClaimState = "PASS"
	ClaimFail          ClaimState = "FAIL"
	ClaimInconclusive  ClaimState = "INCONCLUSIVE"
	ClaimNotApplicable ClaimState = "NOT_APPLICABLE"
)

// EvidenceKind names one evidence obligation.
type EvidenceKind string

// Evidence obligations. Each is produced by exactly one check; a check may
// produce several.
const (
	KindChangeVisible     EvidenceKind = "change-visible"
	KindCompileClean      EvidenceKind = "compile-clean"
	KindVetClean          EvidenceKind = "vet-clean"
	KindFixScan           EvidenceKind = "fix-scan"
	KindInlineMigration   EvidenceKind = "inline-migration"
	KindDialAddress       EvidenceKind = "dial-address"
	KindTestsPass         EvidenceKind = "tests-pass"
	KindLintCorrectness   EvidenceKind = "lint-correctness"
	KindLintReliability   EvidenceKind = "lint-reliability"
	KindLintSecurity      EvidenceKind = "lint-security"
	KindLintSimplicity    EvidenceKind = "lint-simplicity"
	KindLintOperability   EvidenceKind = "lint-operability"
	KindLintArchitecture  EvidenceKind = "lint-architecture"
	KindLintReuse         EvidenceKind = "lint-reuse"
	KindFormatClean       EvidenceKind = "format-clean"
	KindModuleTidy        EvidenceKind = "module-tidy"
	KindHygieneScan       EvidenceKind = "hygiene-scan"
	KindTestNatives       EvidenceKind = "test-natives"
	KindComplexityMetrics EvidenceKind = "complexity-metrics"
	KindArchitectureScan  EvidenceKind = "architecture-scan"
	KindDuplicationScan   EvidenceKind = "duplication-scan"
	KindWorktreeReadOnly  EvidenceKind = "worktree-readonly"
	KindScopeConformance  EvidenceKind = "scope-conformance"
	KindAcceptance        EvidenceKind = "acceptance-tests"
	KindRequirements      EvidenceKind = "behavioural-requirements"
	KindRaceClean         EvidenceKind = "race-clean"
	KindLeakClean         EvidenceKind = "goroutine-leak-clean"
	KindPolicyGuard       EvidenceKind = "policy-guard"
	KindGoroutineLifetime EvidenceKind = "goroutine-lifecycle"
	KindBoundedResources  EvidenceKind = "bounded-resources"
	KindResourceFlow      EvidenceKind = "resource-flow"
	KindNetworkScan       EvidenceKind = "network-scan"
	KindTxPairing         EvidenceKind = "tx-pairing"
	KindMigrationOrder    EvidenceKind = "migration-order"
	KindAPICompat         EvidenceKind = "api-compat"
	KindAntiWeakening     EvidenceKind = "anti-weakening"
	// KindPinnedExpectations is the base revision's own tests, with the
	// fixtures they had there, run against the change's code. It is what tells
	// a test that was edited from a test whose expectation was overturned.
	KindPinnedExpectations EvidenceKind = "pinned-expectations"
	KindMutationSignal     EvidenceKind = "mutation-signal"
	// KindMutationProbe is the mutation check run on a change that edits code
	// and no test with it. It looks for the same thing as the signal and holds
	// nothing to account: what it finds is advice.
	KindMutationProbe     EvidenceKind = "mutation-probe"
	KindBenchDelta        EvidenceKind = "bench-delta"
	KindAllocDelta        EvidenceKind = "alloc-delta"
	KindMaintainDelta     EvidenceKind = "maintainability-delta"
	KindVulnerabilityScan EvidenceKind = "vulnerability-scan"
	KindDependencyDelta   EvidenceKind = "dependency-delta"
	// KindBaseComparison is the base side of the comparison itself. No check is
	// planned to produce it; it is what a claim is missing when the base revision
	// could not be judged and the claim holds findings nothing could attribute.
	KindBaseComparison EvidenceKind = "base-comparison"
)

// Basis says how the producer of an obligation knows what it reports. A claim
// that passes is only as strong as the weakest basis under it, and a reader
// deciding how far to trust an ADMITTED needs to see which it was.
type Basis string

// Bases, strongest statement about the running program first.
const (
	// BasisObserved means the code ran and this is what it did, on the runs
	// that happened and no others.
	BasisObserved Basis = "observed"
	// BasisInferred means the fact was derived from the program's types and
	// control flow without running it.
	BasisInferred Basis = "inferred"
	// BasisHeuristic means the source text was recognised by its shape and its
	// names; code that does the same thing under other names is not seen.
	BasisHeuristic Basis = "heuristic"
	// BasisRecorded means a fact about the change itself: its files, its diff,
	// its policy.
	BasisRecorded Basis = "recorded"
)

// BasisOf reports how an obligation's producer knows what it reports. A kind
// the table does not name is one whose producer reads the shape and names of
// the source, which is the weakest basis and therefore the default: a new
// obligation has to be listed to claim more.
func BasisOf(kind EvidenceKind) Basis {
	if basis, listed := bases()[kind]; listed {
		return basis
	}
	return BasisHeuristic
}

// bases is the table BasisOf reads.
func bases() map[EvidenceKind]Basis {
	out := map[EvidenceKind]Basis{}
	for _, kind := range []EvidenceKind{
		KindTestsPass, KindAcceptance, KindRequirements, KindRaceClean, KindLeakClean,
		KindMutationSignal, KindMutationProbe, KindBenchDelta, KindAllocDelta, KindPinnedExpectations,
	} {
		out[kind] = BasisObserved
	}
	for _, kind := range []EvidenceKind{
		KindCompileClean, KindVetClean, KindFixScan, KindInlineMigration, KindDialAddress,
		KindLintCorrectness, KindLintReliability, KindLintSecurity, KindLintSimplicity,
		KindLintOperability, KindLintArchitecture, KindLintReuse, KindAPICompat,
		KindVulnerabilityScan, KindFormatClean, KindModuleTidy, KindComplexityMetrics, KindResourceFlow,
	} {
		out[kind] = BasisInferred
	}
	for _, kind := range []EvidenceKind{
		KindChangeVisible, KindWorktreeReadOnly, KindScopeConformance, KindPolicyGuard,
		KindMigrationOrder, KindDependencyDelta, KindBaseComparison,
	} {
		out[kind] = BasisRecorded
	}
	return out
}

// RequiredEvidence is one obligation the plan commits to producing. An
// obligation with no produced result forces INCONCLUSIVE on its claim; it is
// never silently downgraded to PASS.
type RequiredEvidence struct {
	Kind     EvidenceKind `json:"kind"`
	Producer string       `json:"producer"`
	Claim    Dimension    `json:"claim"`
	Because  string       `json:"because"`
	Basis    Basis        `json:"basis"`
}

// QualityClaim is the judgement for one dimension of one run.
type QualityClaim struct {
	Dimension       Dimension      `json:"dimension"`
	State           ClaimState     `json:"state"`
	EvidenceRefs    []string       `json:"evidenceRefs"`
	MissingEvidence []EvidenceKind `json:"missingEvidence"`
	Reason          string         `json:"reason"`
}

// Verdict is the admission outcome.
type Verdict string

// Verdicts and their exit codes.
const (
	VerdictAdmitted     Verdict = "ADMITTED"
	VerdictRejected     Verdict = "REJECTED"
	VerdictInconclusive Verdict = "INCONCLUSIVE"
)

// ExitCode maps a verdict onto the process exit status.
func (v Verdict) ExitCode() int {
	switch v {
	case VerdictAdmitted:
		return 0
	case VerdictRejected:
		return 1
	default:
		return 2
	}
}

// AdmissionDecision is the full result of an admission run.
type AdmissionDecision struct {
	Verdict                 Verdict            `json:"verdict"`
	Claims                  []QualityClaim     `json:"claims"`
	UnmetObligations        []RequiredEvidence `json:"unmetObligations"`
	SufficientForCompletion bool               `json:"sufficientForCompletion"`
	Reason                  string             `json:"reason"`
}

// Decide applies the decision rule exactly: any applicable FAIL rejects; else
// any applicable INCONCLUSIVE is inconclusive; else the change is admitted.
func Decide(claims []QualityClaim) Verdict {
	if slices.ContainsFunc(claims, func(c QualityClaim) bool { return c.State == ClaimFail }) {
		return VerdictRejected
	}
	if slices.ContainsFunc(claims, func(c QualityClaim) bool { return c.State == ClaimInconclusive }) {
		return VerdictInconclusive
	}
	return VerdictAdmitted
}

// ClaimsInState returns the claims in one state, in dimension order.
func ClaimsInState(claims []QualityClaim, state ClaimState) []QualityClaim {
	var out []QualityClaim
	for _, c := range claims {
		if c.State == state {
			out = append(out, c)
		}
	}
	return out
}

// DecisionReason is a single sentence naming why the verdict came out as it
// did, for the top of the report and for the agent protocol.
func DecisionReason(verdict Verdict, claims []QualityClaim) string {
	switch verdict {
	case VerdictAdmitted:
		return "every applicable quality claim has sufficient evidence"
	case VerdictRejected:
		return "failing claims: " + joinDimensions(ClaimsInState(claims, ClaimFail))
	default:
		return "claims without sufficient evidence: " + joinDimensions(ClaimsInState(claims, ClaimInconclusive))
	}
}

func joinDimensions(claims []QualityClaim) string {
	names := make([]string, 0, len(claims))
	for _, c := range claims {
		names = append(names, string(c.Dimension))
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// Blocking reports whether one piece of evidence can fail its claim: it must be
// required, and either new or exempt from debt grandfathering.
type Blocking func(evidence.Evidence) bool
