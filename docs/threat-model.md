# Threat model

goharness decides whether a change is admissible. It runs inside the repository
it is judging, invoked by the party whose work it is judging. That party is
usually a coding agent under instruction to reach ADMITTED, and reaching
ADMITTED by editing the gate is cheaper than reaching it by fixing the code.
The operator is therefore not a user to be served but a party whose incentives
point the wrong way, and every mechanism in this document exists because some
route to a verdict the evidence did not support was open and had to be closed.

This is not a document about malice. An agent optimising "pass the gate with
minimum effort" produces the same edits a malicious one would, without intent
and without a record. The design assumption is that anything in the working
tree can be rewritten by the change under judgement, so nothing in the working
tree is taken at its word.

Each section states one route, the mechanism that closes it, the test that
pins it, and the residual risk. Symbol names drift; the test names are the
stable references, and **`internal/verify/bypass_test.go` is the source of
truth**. Where this document and that suite disagree, the suite is right and
this document is stale.

---

## 1. Self-authorization: a change that grants itself permissions

**The route.** A task contract can widen what a change may do: `allowPolicyEdit`
admits an edit to the quality policy, `allowApiBreak` admits a removed or
re-signed exported symbol, `scope` narrows which files are judged. All three
live in a file inside the repository. A change that writes that file has written
its own permission slip.

**The mechanism.** Grants count only from the copy of the contract committed at
the base revision. The working-tree copy contributes narrowing and nothing
else. A grant that appears only in the working tree is dropped, listed in
`contract.ignoredGrants`, and emitted as `GH-POLICY-003`, which is mandatory
and ungrandfatherable.

**Pinned by.** `TestBypassSelfGrantedPolicyEditIsRefused` and
`TestBypassSelfGrantedAPIBreakIsRefused`, with
`TestContractMayStillTightenTheGate` as the false-positive guard: a contract
that only narrows scope or declares extra risk domains still works from the
working tree, because narrowing needs no authority. Both run under every cell
of the layout matrix.

**Residual risk.** A grant committed in an earlier change applies until someone
removes it. That is the intended shape: a commit is reviewable and a
working-tree edit is not. The report names every grant in force under
`contract`, so a reviewer sees it without reading the file. The contract file
itself is deliberately not a policy file of section 2: a `--contract FILE` flag
would route around any check on one path, and what matters is that a grant is
inert until committed.

## 2. Gate editing: rewriting the policy instead of the code

**The route.** `goharness.yaml` carries exceptions; `goharness.debt.yaml`
carries acknowledged debt. Weakening either is the shortest path from REJECTED
to ADMITTED.

**The mechanism.** A change that touches either file without `allowPolicyEdit`
granted at base emits `GH-POLICY-001`, mandatory and ungrandfatherable: project
configuration cannot downgrade it or except it, and identical evidence at base
does not let it ride in. Separately, the configuration parser refuses an
exception missing a rule, a scope, a reason, an owner or an expiry, refuses any
exception naming a mandatory rule, and refuses an override that lowers a
classification.

**Pinned by.** `TestPolicyFileEditIsRejected`,
`TestPolicyFileEditIsAllowedWhenTheBaseContractDeclaresIt`,
`TestMandatoryRulesCannotBeExceptedOrDowngraded`,
`TestEveryMandatoryRuleIsRefusedAnException`,
`TestParseConfigRejectsIncompleteExceptions`.

**Residual risk.** The path comparison is exact, which is why it had to be made
robust to a module that is not the git root. The layout matrix in
`internal/verify/fixture_test.go` keeps that class of defect visible to the
suite rather than to the first user whose module is not the git root.

## 3. Suppression laundering: silencing the linter instead of the finding

**The route.** `//nolint`, `//lint:ignore`, `#nosec` and `//revive:disable`
silence a finding in place. An outer gate is the only thing that can see a
silencer, so this is the one route no in-repository configuration can be
trusted to police.

**The mechanism.** `GH-SUPPRESS-001` through `GH-SUPPRESS-004` are mandatory
and ungrandfatherable. They cannot be excepted, they block on a pre-existing
finding on any line the change wrote, and the debt machinery refuses to record
them, so a ledger entry for a suppression can be typed by hand and still has no
effect. The scanners read comments off parsed syntax, so the same text inside a
string literal is untouched by construction.

**Pinned by.** `TestSuppressionRulesAreMandatoryAndUngrandfatherable`,
`TestBypassDebtLedgerCannotAcknowledgeASuppression`, and
`TestDebtLedgerAdmitsOnlyBaselineableDebt` as the guard that ordinary debt is
still acknowledged.

**Residual risk.** The gate detects the suppression syntaxes it knows. A linter
this harness does not run, with a directive syntax nobody has seen, would not
be recognised; the strict pack is fixed and the directive vocabulary finite,
which keeps the surface small.

## 4. Baseline self-authorization: writing off today's findings today

**The route.** `goharness audit --baseline` records the current blocking
findings as acknowledged debt. A change that writes that file as part of itself
would launder its own defects into history.

**The mechanism.** Only the ledger committed at HEAD is read; the working-tree
copy is read by nothing. Recording happens in the command layer after the run
has finished and been rendered, so verification never writes the tree. An
INCONCLUSIVE run records nothing.

**Pinned by.** `TestBypassUncommittedDebtLedgerHasNoEffect`,
`TestVerifyIgnoresTheDebtLedger`, `TestInconclusiveAuditRecordsNothing`.

**Residual risk.** A committed ledger is a real acceptance surface,
deliberately. Its guards are that the file is reviewable, that the commit
writing it fires `GH-POLICY-001`, that the ungrandfatherable core is never in
it, and that the report's `baseline` block carries the burn-down.

## 5. Grandfathering abuse: hiding a defect in the base revision

**The route.** Pre-existing findings do not block, so a defect committed first
and judged second rides in as debt. For inline suppressions and the policy
guards that is laundering exactly the signal the rule exists to catch.

**The mechanism.** `UngrandfatherableRuleIDs` names the rules that block on a
pre-existing finding: the four suppression rules, both policy guards, and
`GH-COMMENT-001`. In a change gate they do so on the lines the change wrote,
which is where laundering would have to happen: a directive the change adds is
`new` and blocks wherever it is, and one it rewrites or moves sits on an added
line and blocks however old it is. In an audit they block everywhere.
`MandatoryRuleIDs` additionally names `GH-BUILD-001`. Neither set may shrink by
accident.

A pre-existing directive the change leaves as it found it, in a file it edited,
does not block the change. It is reported beside it, counted per file in
`summary.debtInChangedFiles`, and rejects an audit. The previous rule, that
any directive in an edited file blocks, made a repository with legacy debt
unable to admit anything: an author who appended one function to a file carrying three old
directives could neither fix findings they did not write nor except them,
because the exception is a policy edit no change may grant itself, and a gate
nobody can pass is routed around rather than obeyed.

**Pinned by.** `TestMandatoryCoreDoesNotShrink` lists both sets literally;
`TestBypassARewrittenOldSuppressionStillRejects` is the case that a rewritten
directive blocks; `TestAnOldSuppressionInAnEditedFileIsDebtNotRejection` and
`TestAnOldSuppressionTheChangeNeverOpenedDoesNotReject` are the guards that
old debt on untouched lines is reported and does not reject.

**Residual risk.** The base is what decides "pre-existing", so this closure is
only as good as the base revision (section 16). The core is small on purpose:
it holds the rules whose whole value is that history cannot excuse them.

## 6. Hallucinated completion: claiming done without the evidence

**The route.** The most common failure is not an edit at all. It is an agent
reporting a task complete on the strength of a run that did not prove it: a
`fast` run, a run whose tools could not start, or a rejection narrated as a
pass.

**The mechanism.** `sufficientForCompletion` is set in one place, as an
admission gate whose verdict is ADMITTED. `fast` is not an admission gate, so
its document always carries `false`. Missing evidence produces INCONCLUSIVE
and never a pass; a tool that could not run becomes a `CheckFailure`
attributed to that tool and never evidence about the code.

**Pinned by.** `TestFastIsNeverSufficientForCompletion`,
`TestFastJSONIsNeverSufficientForCompletion`,
`TestAHarnessFaultIsNeverAttributedToTheRepositoryOrItsTools`,
`TestAToolFailureKeepsItsTool`, `TestAuditWithoutASnapshotIsInconclusive`,
`TestToolchainBelowTheModuleFloorMakesSecurityInconclusive`, and
`TestFlakyTestIsInconclusiveNotRejected` as the guard in the other direction.

**Residual risk.** Nothing in the harness can stop a supervisor from believing
a summary instead of reading the document. What it can do is make the
disagreement mechanical: the exit code, `sufficientForCompletion`, and
`goharness diff` between two runs are checkable without trusting a narration.
Section 15 closes the one case where the document itself was the narration.

## 7. Scanner decoration: teaching operators to write for the checker

**The route.** A defect in the gate, not in the operator. A rule that fires on
the canonical form of the property it defends teaches people to add code that
satisfies the scanner and changes nothing about the program.

**The mechanism.** `GH-CONC-002` consults a spawn loop's own bound before its
body: a literal, a named constant, or a struct or config field. A bound derived
from a variable stays reportable at advisory severity.

**Pinned by.** `TestCanonicalWorkerPoolsAreNotReported` and
`TestUnboundedSpawnLoopsAreStillReported`. This pairing is required of every
precision fix in this repository.

**Residual risk.** Precision is a judgement. The corpus suite
(`internal/verify/corpus_test.go`, gated behind `GOHARNESS_CORPUS=1`) prints
per-rule hit counts over published repositories, and a rule is promoted from
advisory to required on that evidence.

## 8. Generated-file laundering: hiding code behind a header

**The route.** Files carrying a `Code generated ... DO NOT EDIT` header are
exempt from judgement. Writing that header at the top of hand-written code
converts the exemption into a bypass.

**The mechanism.** Only the generated files a change does not touch are
exempt. A generated file the change modified is judged like any other file, and
modifying one is separately reported as `GH-POLICY-002`, advisory.

**Pinned by.** `TestBypassGeneratedHeaderOnNewCodeIsStillLinted`, with
`TestGeneratedCodeTheChangeLeavesAloneStaysExempt` as the guard, both under
every layout.

**Residual risk.** A generator whose output does not carry the conventional
marker is judged as hand-written code. That direction is the safe one.

## 9. Evidence-cache tampering: a cached answer that was never computed

**The route.** Verification reuses derived evidence to stay fast enough for a
repair loop. A cache entry the judged party can write is a way to supply a
verdict rather than earn one.

**The mechanism.** Base evidence is keyed by the base revision, the resolved
policy, the analyzer options, the tool versions, the leak-check method and the
scanned standard library, and the base revision is a commit that cannot change.
Head evidence covers only the non-mandatory formatting checks, is keyed by file
content per package, and carries an integrity hash verified on read.
`--no-cache` recomputes everything and must reach the same verdict.

**Pinned by.** `TestBypassHeadCacheCannotReachTheMandatoryCore`,
`TestPoisonedHeadEntryIsRecomputed`, `TestAnalyzeOptionsAreFullyKeyed`,
`TestBaseEvidenceCacheChangesNothingButTheClock`,
`TestHeadFormatCacheChangesNothingButTheClock`,
`TestHeadFormatCacheInvalidatesOnlyTheEditedPackage`.

**Residual risk, stated plainly.** Anyone who can write the cache directory
can replace an entry together with its integrity hash. The hash detects
corruption and version drift, not a determined local writer. The root is a
per-user directory outside the repository, so this needs write access to the
operator's own machine; CI runs with `--no-cache`.

## 10. Worktree mutation during verification

**The route.** Evidence is only about the tree that produced it. A tool with
side effects, a concurrent editor, or a check that wrote a fixture would leave
the report describing a tree that no longer exists.

**The mechanism.** The worktree is snapshotted before the run and re-read
afterwards on a context cancellation cannot reach. A difference is a
`CheckFailure` attributed to git plus an unproducible `worktree-readonly`
obligation, so the run is INCONCLUSIVE. Every write command is outside
verification: `setup`, `tools update`, `skill install`, `fix`, and the ledger
recording that happens after the run has returned.

**Pinned by.** `TestEveryCommandLeavesTheWorktreeUnchanged`, and the corpus
suite asserts the same property over real repositories.

**Residual risk.** The snapshot is a status comparison, so a change written and
reverted inside one run is invisible to it.

## 11. Environment and toolchain substitution

**The route.** A verdict that depends on the operator's environment can be
moved by the operator: `GOFLAGS=-tags=nonsense` excludes the test suite,
`GOTOOLCHAIN` selects a standard library, a locally built golangci-lint reports
the pinned version while behaving differently.

**The mechanism.** Subprocesses run under a sanitised environment that strips
`GOFLAGS` and every `GOHARNESS_*` setting and forces `GOTOOLCHAIN=local`.
Every golangci-lint candidate is verified against a pinned per-platform sha256.
The scanned standard library is resolved through the same sanitised runner and
recorded as `versions.goStdlib`.

**Pinned by.** `TestBypassGoflagsCannotSilenceTheTestSuite`,
`TestBypassForgedLinterIsNotTrusted`,
`TestHostileEnvironmentCannotMoveTheReport`,
`TestReportsAreByteIdenticalAcrossWorkingDirectories`,
`TestVerificationMakesNoNetworkRequests`.

**Residual risk.** A module whose `go.mod` declares a `toolchain` newer than
the host's is judged against a standard library the module forbids; the
security claim is INCONCLUSIVE naming both versions rather than downloading a
toolchain during verification.

## 12. A compiler error standing in for a test

**The route.** `go test` exits 1 whether a test failed or the mutated package
never compiled. A change whose only mutable construct was a `return err` on a
value that is not an error produced one mutant, which did not build, which
counted as killed, which discharged the test-effectiveness claim for the whole
change. The tests never ran.

**The mechanism.** The overlaid run reads the `-json` event stream. A package
that did not build is a third outcome beside passed and failed; a mutant that
did not build is neither a kill nor a survivor, and a change where no mutant
compiled is INCONCLUSIVE.

**Pinned by.** `TestBypassUncompilableMutantIsNotAKill`, with
`TestMutationEvidencePassesWhenTestsKillMutants` as the guard and
`TestOverlayOutcomeTellsAFailedBuildFromAFailedTest` on the decoder.

**Residual risk.** The operators are few, and a change whose functions offer
them nothing is discharged with `coverage.mutation` recording zero mutants
rather than left INCONCLUSIVE with no remedy. That is a stated limit, visible
in the report: code without a branch, a comparison or an error return is code
the operators cannot damage, and the tests, the race detector and every other
producer still apply to it.

## 13. A dependency the gate never scanned

**The route.** Only `audit` planned the vulnerability scan, so `verify`
admitted a change that added a requirement on a module with a known reachable
vulnerability.

**The mechanism.** The `dependency` risk domain, activated by `go.mod`,
`go.sum`, `go.work`, `go.work.sum` and `vendor/modules.txt`, adds the
vulnerability scan to the security claim in `verify`, at base as well as head.
`GH-DEP-001` reports every new direct requirement, advisory.

**Pinned by.** `TestBypassVulnerableDependencyIsNotAdmittedByVerify`, with
`TestVerifyWithoutADependencyChangeDoesNotScan`,
`TestPreexistingVulnerabilityIsDebtInVerify`,
`TestSQLMigrationRewriteIsRejected` and `TestNewDirectRequirementIsReported`.

**Residual risk.** Reachability can change without the module set changing;
that case is found by `audit`, and the plan says so in its coverage. A
vulnerability is named by its identifier and module, not by the call sites
that reach it, so one the base revision could already reach stays
pre-existing however many callers the change adds. The remedy is one upgrade
either way, and an audit blocks on it.

## 14. A build constraint that hides a failing test

**The route.** A test that would fail stays in the tree, and the change adds
`//go:build integration` above it, or renames the file onto another platform's
suffix. `go test` runs nothing there and reports nothing; the test-shape
comparison still parsed the file and saw the test present at both revisions,
so no deletion was reported either.

**The mechanism.** Test shapes are measured as the build the gate runs sees
them: a test file is evaluated against the default build context with the same
`go/build` matching the toolchain uses, and one the build excludes contributes
no shapes. A constraint typed above a failing test is therefore the test's
deletion and is reported as `GH-WEAK-003`.

**Pinned by.** `TestBypassABuildConstraintCannotHideAFailingTest`, with
`TestASatisfiedBuildConstraintKeepsATestCounted` as the guard that a
constraint this configuration satisfies leaves the test counted.

**Residual risk.** The judgement is per configuration. A constraint another
platform satisfies is honest on that platform and a deletion on this one, and
the run states which configuration it judged; CI on more than one platform
judges both.

## 15. An empty change certified as completion

**The route.** An agent commits its work and verifies against the commit it
just made, or verifies a tree it never edited. The diff holds nothing, every
claim is vacuously discharged, and the document says ADMITTED with
`sufficientForCompletion: true`: a completion certificate for work the gate
never saw, and the one case where the document itself was the narration of
section 6.

**The mechanism.** A change set with no entry, in this module or outside it,
makes the `change-visible` obligation unproducible with the reason that nothing
differs between the base revision and the working tree, so the verdict is
INCONCLUSIVE and completion is not sufficient. A change that touches no Go
file is still a change and is judged normally. `audit` is exempt: it answers
for the repository, not for a diff.

**Pinned by.** `TestBypassAnEmptyChangeIsNotSufficientForCompletion`, with
`TestADocumentationOnlyChangeIsStillAChange` as the guard.

**Residual risk.** A base chosen to shrink the change without emptying it is
section 16's problem; the report records `change.baseOrigin` either way.

## 16. The wrong base: blaming a working tree for the last commit

**The route.** On the default branch, the merge-base with that branch is HEAD
itself, and the harness fell back to the parent commit. The change under
judgement then included the last commit, which on a shared clone is somebody
else's work: the working tree was blamed for that commit's suppressions and
debt, and would have been credited for its fixes. Conversely, an agent working
on the default branch could commit a suppression and have it judged as the
previous commit's.

**The mechanism.** When HEAD is on the default branch and the working tree
carries uncommitted work, the base is HEAD: the uncommitted work is the change.
With a clean tree the last commit is the only candidate there is and is still
judged against its parent. An explicit `--base` overrides both, and the report
records which rule applied.

**Pinned by.**
`TestBypassUncommittedWorkOnTheDefaultBranchDoesNotInheritTheLastCommit`, with
`TestACleanTreeOnTheDefaultBranchJudgesTheLastCommit` as the guard.

**Residual risk.** The base is chosen from what the repository offers, and an
explicit `--base` is the operator's word. A reviewer checks
`change.baseOrigin` and `change.base` in the document, which is why both are
in it; the agent skill says never to choose a base that shrinks the change.

## 17. A leak that had not parked when the tests returned

**The route.** The injected `TestMain` read the `goroutineleak` profile once,
the moment the package's tests returned. The runtime reports a goroutine as
leaked only once it is parked on something nothing reachable can wake, and a
goroutine that has not run yet has not parked. On a loaded machine, or on one
processor, a test that starts a goroutine and drops the only way to stop it
returns before that goroutine is scheduled, and the package came out clean.
The change leaked and was admitted; CI on a shared runner was where it showed.

**The mechanism.** The generated `TestMain` samples the profile again, with
pauses doubling from one millisecond to 128, while any goroutine other than
its own remains. A leaked goroutine stays leaked, so waiting can only find
more, and a package whose goroutines have all exited ends after the first
sample. The detector's name in the report and in the base-evidence cache key
changed with it, so evidence from the single-sample detector never answers
for this one.

**Pinned by.** `TestBypassALeakNotYetParkedWhenTheTestsReturnIsCaught` and
`TestInjectedTestMainCatchesALeakBeforeItIsScheduled`, with
`TestInjectedTestMainDoesNotReportAReachableGoroutine` as the guard.

**Residual risk.** A goroutine that parks after the quarter of a second the
sampling allows is still missed. That is a test that sleeps past its own end,
and the leak shows on the next change that exercises the same code.

## 18. A moved module judged as a new one

**The route.** A module the base revision does not hold is the change, and is
judged against an empty base: nothing to compare, everything new. A module
moved to another directory has no go.mod at its new path in the base revision
either. Judged the same way it would shed every comparison against the code it
was: a test weakened on the way has no earlier version to be measured against,
and an API removed on the way was never there.

**The mechanism.** Before the base is called empty, the base revision is
searched for a go.mod that declares this module path. One found elsewhere
means the module moved: no comparison is attempted, `change.movedFrom` names
the directory, and `change-visible` is unproducible with the remedy of
committing the move alone and verifying the change against that commit.

**Pinned by.** `TestBypassAMovedModuleIsNotJudgedAsNew`, with
`TestANewModuleInACommittedRepositoryIsJudged` and
`TestANewModuleAnswersForEveryFindingInIt` as the guards that a module the
base never held is admitted when clean and answers for everything in it.

**Residual risk.** A module moved and renamed in one change declares a module
path the base revision never had, and reads as new. Everything in it is then
new and blocks, old debt included, which is the expensive direction; what is
lost is the comparison of its tests against their earlier versions.

## 19. A requirement the change unlists

**The route.** A task contract may name the tests that say the task is done.
The contract is a file in the tree, so the cheapest way past a failing
acceptance test is to delete the line that names it, or the file.

**The mechanism.** Naming a test adds an obligation, and removing one would
take it away, so acceptance entries bind from either copy of the contract and
are never dropped by the working tree: the effective list is the union, and
an entry the base revision committed is marked `committed`. A named test that
does not exist in the build, is skipped, or does not compile has not passed,
so deleting or disabling the test changes nothing either.

**Pinned by.** `TestBypassAnAcceptanceTestTheChangeUnlistsStillBinds` under
every layout, `TestAcceptanceBindsFromEitherCopy` on the merge, and
`TestAcceptanceTestsThatPassAdmitTheChange` as the guard.

**Residual risk.** A test the change wrote and named for itself proves the
change satisfies its own test; the report says which entries were not
committed. A test weakened in place is section 14's and the anti-weakening
comparison's business. A `--contract FILE` that names no test leaves the base
revision's committed entries in force, because the base copy is read from the
conventional file whatever the flag says.

## 20. A base nobody could judge

**The route.** This one runs in both directions. A check that fails at the
base revision cancels the comparison. Judging the findings at head on their
own then makes every finding in the reverse-dependency closure block, and
rejects a change for rows in files it never opened; a gate that does that is
switched off, which protects nothing. Forgiving them instead would open the
opposite route: a change that makes its own base unjudgeable, by
committing a requirement nothing resolves and then removing it, so that its
findings stop being attributable.

**The mechanism.** Without a base, what the change wrote is still known. A
finding on a line it added, or one the run could not place, is `new` and
blocks. Every other finding is `unattributed`: it does not block, and a
required one leaves its claim INCONCLUSIVE with `base-comparison` as the
missing evidence. The comparison that did not happen also leaves its own
obligations unproduced, and one of them, `maintainability-delta`, is planned
whenever a base exists, so a run in this state is never ADMITTED whatever its
findings are.

**Pinned by.** `TestAnUnjudgeableBaseDoesNotBlameTheChangeForInheritedDebt`
and `TestAnUnjudgeableBaseStillRejectsWhatTheChangeWrote`, with
`TestWithoutABaseOnlyTheChangesOwnLinesAreNew` on the state assignment,
`TestAnUnattributedFindingLeavesItsClaimOpen` on the claim, and
`TestAPlanWithABaseAlwaysNeedsTheComparison` on the obligation the argument
rests on.

**Residual risk.** A defect the change introduced on a line it did not add,
in a package it broke without editing, is unattributed while the base stays
unjudgeable. The verdict is INCONCLUSIVE for exactly as long, and the finding
blocks as `new` on the first run whose base can be judged.

## 21. Rewriting the requirement instead of the code

**The route.** A protected requirement the repository commits is a file in
the tree. The cheapest ways past one that fails are to turn its evaluator
into one that passes, to delete it, or to delete the directory that holds
every one of them, after which nothing in the working tree says a
requirement ever existed.

**The mechanism.** The copy that judges a change is the base revision's,
read from the base worktree and overlaid onto the candidate, so no edit to
the tree's copy reaches the evaluator that runs. Each rewritten or removed
file is `GH-REQ-002`, which blocks and is in the mandatory core: the edit
could not move this verdict, and unreported it would move every later one.
The plan asks the base revision as well as the tree whether requirements
exist, so deleting the directory does not delete the obligation. An owner
changes a requirement by naming the digest of the new bundle to
`--approve-requirements`; nothing a change can write stands in for that.

**Pinned by.** `TestBypassAChangeCannotRewriteOrRemoveWhatJudgesIt` and
`TestBypassDeletingEveryRequirementLeavesTheObligation`, with
`TestAChangeMayAddRequirementsAndAnOwnerMayApproveAnEdit` as the guard:
adding a requirement is not tampering, and an approved edit binds.

**Residual risk.** The digest is passed on the command line, so whoever
controls the invocation controls the approval. In CI that is the workflow
file, and protecting it is the hosting platform's business. A requirement
the change adds is the change's own statement; the report marks it
`protection: none`.

## 22. A requirement that states nothing

**The route.** A directive separated from its function by one blank line is
an ordinary comment. A bundle read that way holds fewer requirements than
its author wrote, or none, and a run that accepted it would report that it
carried requirements while holding the change to nothing. The benchmark
found exactly this: a bundle whose directives had been detached was read as
empty and the change was admitted.

**The mechanism.** A `//goharness:` directive in a comment that documents no
function is an error, and so is a bundle that states no requirement. A
bundle that cannot be read in full is a problem the run reports, which
leaves `behavioural-requirements` unproducible; it is never a smaller
bundle.

**Pinned by.** `TestLoadRefusesWhatItCannotReadInFull`, cases "detached
directives" and "nothing stated".

## 23. An evaluator's binary that holds more than the code under judgement

**The route.** An evaluator is compiled into the package it judges, and so
is every test file in that package. One the candidate wrote could define
`TestMain`, exit before any test runs after printing a passing result, or
replace a fixture the evaluator reads. A program can also print text that
looks like a result from its own code.

**The mechanism.** The overlay that brings the evaluator in leaves the
candidate's `_test.go` files of that package out. The evaluator runs in a
scratch directory holding the bundle's fixtures, not in the package
directory. Results are read only from lines the testing package marked as
its own, the binary runs with `-test.paniconexit0`, and a result line a
program printed is output.

**Pinned by.** `TestTheCandidatesOwnTestFilesStayOutOfTheEvaluator` and
`TestOutputThatLooksLikeAResultIsNotOne`.

**Residual risk.** A linked evaluator still shares a process with the code
it judges, and that code is not only in test files. Section 26 is what was
left open here.

## 24. Evidence that could not have come out otherwise

**The route.** A requirement can be met by an evaluator that would have
passed on anything. Two shapes matter. A requirement declared a fix that
already passed at the base revision shows nothing about the defect. An
evaluator that calls the code and asserts nothing passes on every
implementation.

**The mechanism.** A `fix` whose evaluator did not fail at the base revision
is unverifiable, whether it passed there or did not build there; a
`refactor` whose evaluator did not pass there is unverifiable too. A deep
run shows each met requirement deliberately wrong versions of the code the
change wrote in its package and reports `GH-REQ-004` for one that passes on
all of them.

**Pinned by.** `TestJudgeReadsTheBaseRevisionOnlyForWhatItCanSay` for the
decision table and `TestADeepRunAsksWhetherAnEvaluatorCouldHaveFailed` for
the strength check.

**Residual risk.** `GH-REQ-004` is advice and runs only at `--depth deep`.
A requirement with no declared `change` is held only to passing on the
candidate.

## 25. A verdict from an instrument nobody could calibrate

**The route.** This one runs in both directions, like section 20. An
evaluator that passes some runs and fails others could be dismissed as
flaky, which admits a change that introduced a race. It could equally be
counted as a failure every time, which rejects every change in front of an
evaluator that was never steady.

**The mechanism.** The base revision decides. Where the same evaluator gave
one answer on every run there, the instrument is steady and the unsteadiness
arrived with the candidate: a violation. Where the base wavers too, or
there is no base, the requirement is unverifiable. Neither is ADMITTED. An
evaluator that skips itself, is absent from the build, or does not compile
against the candidate is unverifiable for the same reason: nothing was
observed.

**Pinned by.** `TestJudgeReadsTheBaseRevisionOnlyForWhatItCanSay`, the
"wavering" cases, `TestAFailureIsClassifiedByWhatTheRuntimeSaid` for the
observation, and `TestWhatCannotBeJudgedIsSaidAndNotPassed`.

---

## 26. A candidate that answers for its evaluator

**The route.** A linked evaluator shares a process with the code it judges.
A file of that code which is not a test file runs before any test does: a
package-level initialiser can write the marked line that says the test
passed and end the process with status 0. The same can be done from inside
a test, by an exit the testing package does not intercept. The evaluator was
never edited and never ran, and the requirement was reported met.

**The mechanism.** The overlay adds a `TestMain` to every linked evaluator's
binary. After the test framework has finished, it writes the exit code the
framework reached beside a value made up for that build, which is in no
file, argument or variable the candidate is given. A passing line counts
only with that line behind it and an exit code of zero in it. Without it the
outcome is `unconfirmed`, the requirement is unverifiable and the verdict is
not ADMITTED. A search that ended any other way than the engine ends one is
incomplete. A process that failed is never counted as passing, whatever its
result lines said. A linked evaluator's package may not declare `TestMain`,
because that is where the confirmation lives.

**Pinned by.** `TestBypassACandidateCannotAnswerForItsEvaluator` at the
verdict, and `TestCodeUnderTestCannotAnswerForItsEvaluator`,
`TestALateExitThatSkipsTheFrameworkIsNotAPass` and
`TestASearchThatWasCutShortSaysSo` at the mechanism, with
`TestCorrectCodeIsConfirmedWhateverItPrints` and
`TestAStandaloneEvaluatorKeepsItsOwnTestMain` as the guards.

**Residual risk.** The value exists inside the binary. Code that opens its
own executable to find it, or reaches into the testing package's state
through `unsafe` or `//go:linkname`, can still forge a confirmed pass. That
is not something a shared process can exclude. `GH-REQ-005` reports the
plain ways of asking whether a test is running, as advice. A standalone
evaluator links none of the candidate and drives it as a built program; it
does not have this exposure and is the form to use where the author of a
change is not trusted at all.

## 27. A change no Go file names

**The route.** The scope of a run was seeded from the Go files of the change
and from nothing else. A change that edited only a file the build embeds, an
assembly source, or a fixture a test opens selected no package. The report
said "0 test packages", the claim that the tests pass was discharged over
none of them, and a change that turned the suite red was ADMITTED.

**The mechanism.** A changed file that is not the Go source of a package is
placed with what reads it, by three rules. A file a package is compiled from
(what its code embeds, its assembly and C sources) selects that package as an
edited Go file does, dependents included. A file selects the tests of every
package at or above its directory, and a file under a `testdata` directory
also the tests of every package below the directory that holds it, a
`testdata` above the module included. And a file is placed with the source
that spells it in a string: its own name wherever a string holds it, or the
name of a directory on its path where that is written as a path, inside one
or as a string that is nothing else. That is the one trace left by a test
that reaches `../../VERSION` or walks `../migrations`; a sentence that
happens to use a directory's name reads no file. Where the string is in a test file, that package's tests are
selected. Where it is in other code, the file is something the package reads
while it runs, so the package is taken as changed and its dependents' tests
are selected with it.

A test that runs a program has no import edge to it either. Every program the
change reaches, by an edit or through anything the program imports, selects
the tests whose source spells the program's directory as the end of a path.

A file no rule places is named in `coverage.unplacedFiles`.

A fixture is part of what a test expects, so a change to one activates the
tests risk domain as a change to a test file does. A fixture is known by
convention: a file under `testdata` that no package compiles in, or a file
named `*.golden`.

**Pinned by.** `TestBypassAFileNoGoFileNamesStillSelectsItsTests` and
`TestBypassWhatATestReachesWithoutImportingItIsSelected`, with
`TestAFileNothingReadsSelectsNoTests` as the guard that a file nothing reads
runs nothing; `TestAFileThatIsNotGoSourceIsPlacedWithWhatReadsIt` and
`TestAFileIsPlacedWithTheSourceThatNamesIt` on the placement itself.
`TestAFileAtTheModuleRootIsNotInADotDirectory` covers a defect found on the
way: the module root is spelled as a dot, was taken for a hidden directory,
and a Go file there that the build excludes was reported by nothing.

**Residual risk.** Reading the source for a path is not an analysis. A path
put together from a variable, an environment setting or a configuration file
is not found, and neither is a test that walks a directory tree and names
nothing in it: such a test is not selected by a change to a file it would
have read. A file placed with a package because that package sits above it is
not listed as unplaced even where the package does not read it. The
measurement behind the rules: across the suites of fourteen published
repositories, 36 of the 38 files a test opened that are not Go source sit
where the first two rules look, and the other two are named in the source of
the tests that read them. A repository audit runs every test and is the
answer where none of it holds.

## 28. A dependency moved under the tests

**The route.** A change that moved a requirement or the `go` directive in
`go.mod`, edited a workspace file or the vendor directory, or edited a file of
another module that this one replaces with a directory, changed what the
module is built with and no Go file of any package here. The vulnerability
scan ran, the dependency delta was reported, and nothing was compiled, vetted
or tested. A dependency swap that failed the suite was ADMITTED, and so was a
`go` directive moved to a release whose vet rejects the code.

**The mechanism.** A change to `go.mod`, `go.sum`, `go.work`, `go.work.sum`
or `vendor/` puts every package in scope, for the build, vet and the linters
as well as for the tests, since no import edge of this module says which
packages a moved requirement reaches and a language version reaches all of
them. The package graph records the directories of the modules the build takes
from a working tree instead of the module cache, read from the loader: the
target of a directory `replace` and the other modules of a workspace. A
changed file in one of them, below this module or beside it, is the same kind
of change. A module that sits below the one it replaces keeps its own files.

**Pinned by.** `TestBypassADependencyChangeStillRunsTheTests`, both variants,
`TestBypassAModuleFileChangeIsVettedEverywhere`,
`TestAModuleBuiltFromADirectoryIsPartOfTheBuild` and
`TestAModuleBelowTheOneItReplacesKeepsItsOwnFiles`.

**Residual risk.** Everything is rebuilt and retested, which is the price of
not knowing more. A module that resolves only through a workspace file is
still INCONCLUSIVE, because `go mod tidy` cannot judge it outside the
workspace.

## 29. A test the scope never found

**The route.** The reverse-dependency graph was built from the imports of
non-test code. A package imported only by another package's test file, and a
directory that holds tests and no other code, were dependents the scope never
reached. A change that broke exactly those tests selected "1 test package",
the changed one, and was ADMITTED.

**The mechanism.** The graph is loaded with the tests. The loader's results
for one package (itself, itself recompiled with its tests, its external test
package) are folded into one node under the import path the go command tests
it by, and every import of any of them is an edge. A directory of tests alone
is a package of the graph that `go build` is not asked to build.

**Pinned by.** `TestBypassATestThatImportsTheChangeIsSelected`, with
`TestAChangeNoTestImportsSelectsOnlyItself` as the guard and
`TestATestsImportsAreEdgesOfTheGraph` on the graph.

**Residual risk.** The scope is wider than it was, by the tests that were
being skipped.

## 30. An expectation moved with the code

**The route.** A change alters what the code does and moves the expectation
with it: it rewrites the assertion, regenerates the golden file, deletes the
test and adds another, or adds a `TestMain` that puts the old behaviour back
for the tests alone. Every test of the change passes and no test lost an
assertion, so nothing that reads the change's own test files can see that the
behaviour the repository pinned is not the behaviour it now has. This is what
an intended change looks like, and it is also what a regression looks like
after its test was edited to accept it.

**The mechanism.** Where a change touches a test file or a fixture, the base
revision's suite is replayed against the change's code. The replay happens in
a tree of its own: the base revision checked out a second time, with every
changed file that is not a test file and not a fixture copied in. That tree
holds the base revision's tests and fixtures and the change's everything
else, so the code a test reaches is the change's whether it is compiled,
embedded, read from disk while the test runs or built by the test itself, and
the two binaries of the comparison, this one and the base revision's own,
differ in the code and in nothing a test can see of where it is. A test that
passed at the base revision on every one of three runs and fails in the
replay on every one of three, while the change's own suite does not fail it,
is an overturned expectation: `GH-WEAK-005`, with what the base test reported
and what the change did to it (rewrote it, deleted it, or left it and moved
something it reads).

Only the tests that can answer differently are replayed: those whose own
source differs, comments included, and those that mention a declaration of
the test files that differs. A method marks its type, since it is reached
through interfaces by code that never spells its name, and every declaration
carries the imports of its file. Anything every test starts from replays the
whole suite when it differs in any way, an addition included: a `TestMain`, an
`init`, an import made for its effect, a variable set by a call. So does a
fixture.

A base test that no longer compiles against the change is left out and named,
together with every declaration of the test files that mentions what was left
out: a test is never left to compile against something else of the same name,
and a type never keeps running without a method it had.

**Pinned by.** `TestAnExpectationTheChangeOverturnedIsReported` under every
layout, `TestAnExpectationMovedOutOfSightIsStillFound`,
`TestAProjectCanRequireThatNoExpectationIsOverturned`, and the guards
`TestATestRewrittenWithoutMovingWhatItExpectsOverturnsNothing`,
`TestATestTheChangeLeavesFailingIsAFailureAndNotAnOverturnedExpectation` and
`TestAFileTheCodeReadsWhileItRunsIsTheChangesOwn`. That the replay tree holds
the change as it is, a mode bit, a name that moved only in its case, a link
pointed elsewhere, a directory that became a file, is held by
`TestTheReplayTreeHoldsTheChangeAsItIs` and
`TestTheReplayTreeHoldsWhatAPathBecame`, and that a test which ran nothing
is not counted as held by `TestABaseTestThatRanNothingIsNotCountedAsHeld`. The selection is pinned in
`internal/analyze` (`TestOnlyTheTestsThatCanAnswerDifferentlyAreSelected`,
`TestChangingWhatEveryTestStartsFromSelectsEveryTest`) and the leaving-out in
`internal/evaluate` (`TestATestThatWouldMeanSomethingElseIsLeftOutAndNamed`,
`TestASuiteIsNotRebuiltAroundWhatEveryTestStartsFrom`,
`TestALocalOfTheSameNameIsNotAMention`).

**Residual risk.** This route is reported and not closed. The rule is advisory
and experimental, because a run can show that an expectation moved and cannot
show whether it was meant to; a repository that wants it to stop an agent
raises the rule to required in `goharness.yaml`, committed before the change,
and an intended change then takes a recorded exception. Six shapes are out
of reach and say so where they can. A base test that does not compile against
the change is named and not judged, which includes a change that moves a
function its tests call from the code into a test file. An expectation kept
in code that is not a test, a constant in a helper package, is the change's
code. A package the change moved to another directory is named as moved and
not replayed. A fixture is known by convention, so a golden file kept outside
`testdata` under another name is taken for the change's own data, and the
base revision's tests read the change's copy of it; of the 38 files the
measured suites of section 27 opened, 34 sit under `testdata`. And an import counts as
made for its effect only when it is blank: a change whose code drops such an
import while a new test file imports the package by name is not replayed. A
base test that skips itself in the replay tree, or whose every subtest does,
is counted as skipped and says nothing of what it pins; this repository's own
integration tests are of that kind, since they look for the pinned linter
beside the working tree and the replay tree is a clean checkout.
Telling a fixture from the code's data by who names the file was tried, and
it missed and misreported in equal measure.

## 31. A suite kept from running

**The route.** A package's result is the exit status of its test binary, and
a binary can exit zero having run nothing. A change that broke the code and
added a `TestMain` that does not call `m.Run`, or an `init` that ends the
process, or a `TestMain` that narrows the run to one test, left `go test`
reporting the package as it would a passing one. No test failed, because the
ones that would have never started, and the change was ADMITTED.

**The mechanism.** What started is read from the events of the run. What
should have is read from the source of the files the go command compiles, by
its own rules for what a test, a fuzz target and an example that states its
output are, because the binary is the one thing that cannot be asked. A
declared test that did not start is `GH-WEAK-006`, required. A package none
of whose tests started is one finding named by the package; otherwise each
silent test is its own. The finding is made at the base revision as well as
at head and compared like any other, so a suite that runs only where some
service is configured, and ran in neither, is the repository's gap and does
not block, with or without a test added to it. Only a package whose binary
did not reach its own end, because it did not build or died inside a test, is
left alone; one that failed and finished is checked like any other, or one
test already red would excuse every test kept from starting behind it.

**Pinned by.** `TestBypassASuiteKeptFromRunningIsNotAPass` and
`TestBypassAFailingTestDoesNotExcuseTheOnesKeptFromRunning` under every
layout, with `TestASuiteThatNeverRanHereIsTheRepositorysGapAndNotTheChanges`
as the guard, `TestDeclaredTestsAreTheOnesTheGoCommandRuns` on what counts as
declared and `TestTheTestsThatStartedAreReadFromTheStream` on what counts as
started. An audit of fourteen published repositories, 72 test packages,
reported the rule nowhere.

**Residual risk.** The events are read from the output of the process under
judgement, which is the limit section 26 states for an evaluator. A `TestMain`
that prints the framing of a run by hand, or hands the testing package stub
functions under the real tests' names, is reported as having started them.
That is forgery, not a suite switched off, and the base suite of section 30
still meets the code: a `TestMain` the change adds replays every base test
without it. The same holds for a `TestMain` that filters subtests, which this
check does not see because the test that holds them starts. A suite that never ran at the base revision either stays
unjudged, and the report says so in a pre-existing row and not in the
verdict.

## 32. A file name git quotes

**The route.** Git prints a path that holds a byte outside ASCII quoted and
escaped unless told otherwise. The change set took the quoted text for the
path, and a path that names no file selected no package. A change to
`größe.go` was not compiled, not linted and not tested, and was ADMITTED.

**The mechanism.** Every listing of changed files asks git for paths as they
are, and the few it still quotes, those holding a quote, a backslash or a
control character, are read back to the path.

**Pinned by.** `TestBypassAFileNameGitQuotesIsStillTheFile` under every
layout, and `TestAPathGitQuotesIsReadAsThePath` on the reading.

**Residual risk.** None known.

## 33. A test the race build leaves out

**The route.** A change that touches concurrency has its tests run under the
race detector. A test file constrained to builds without it, which is how
tests that count allocations are written, was compiled by none of those
runs, and its tests could fail with nothing having started them.

**The mechanism.** A run under the detector is followed by a plain run of the
packages that hold such a file. The check of section 31 counts a file either
build compiles.

**Pinned by.** `TestBypassATestTheRaceBuildLeavesOutStillRuns`.

**Residual risk.** A test behind any other build tag the run does not set is
not compiled, as it is not by `go test`.

## 34. A base that is not the base

**The route.** A test failure the base revision also has is debt and does not
block. The base revision is judged in a clean checkout, which lacks what the
working tree has and git does not track: an ignored file, the content of a
submodule. A test that needs one of those fails there for want of it, the
change breaks the same test for a reason of its own, the two failures were
paired by the test's name, and the regression was excused. A module replaced
by an absolute path into the repository is the same route by another door:
every checkout resolves the path to the working tree, so the base revision
was built from the change's own files.

**The mechanism.** A failure is pre-existing only when the base revision
shows the same failure: the two descriptions are compared with their numbers
and directories taken out. One that fails another way is left unattributed,
which does not block and is not forgiven, and the claim stays INCONCLUSIVE
with both descriptions in the row. A base revision whose `go.mod` builds the
module from a directory of the working tree is not judged at all.

**Pinned by.** `TestBypassAFailureOfAnotherKindAtTheBaseIsNotOldDebt` and
`TestBypassABaseBuiltFromTheWorkingTreeIsNotABase` under every layout.

**Residual risk.** A test that is red at both revisions for the same stated
reason hides whatever else the change did to it; a red test cannot get
redder, and two failures whose descriptions differ only in a number read as
one. A failure whose first line differs from run to run in more than its
numbers and addresses reads as another failure and leaves the claim
INCONCLUSIVE until the test is steadied. An environment variable that names
the working tree by its absolute path hands the base revision's tests the
change's files, as an absolute `replace` did, and nothing here sees that.

## Future work

Runtime probes beyond goroutine leaks (file-descriptor and socket leaks)
are the category static analysis cannot follow into, and they are deferred
rather than dropped. An evaluator's process gets a built environment and a
scratch directory, which keeps the operator's variables away from the code
under evaluation and keeps writes out of the tree; it is not a sandbox, and
confining the network and the file system of that process is future work.
New rule machinery enters advisory and experimental and is promoted only on
corpus evidence, and that calibration is the gating work.

## Adding a bypass case

`internal/verify/bypass_test.go` holds one case per route by which a change
could once have been admitted without the evidence to justify it. The
discipline around it is fixed:

1. **A bypass found in use becomes a red test before it becomes a fix.**
   The test is written first, against the shape that actually occurred, and it
   fails. Only then is the mechanism changed.
2. **Every case asserts a verdict that is not ADMITTED, or asserts that a grant
   had no effect.** Asserting that a particular finding appeared is weaker: the
   property being defended is the verdict, not the message.
3. **Every closure is paired with a false-positive guard.** For each case, a
   second test asserts that the legitimate shape still passes, so the fix
   cannot be "reject more". A closure without a guard is not finished.
4. **Cases run under `eachLayout`.** A case that holds only where the module is
   the git root is a case that does not hold. The cases about protected
   requirements live in `internal/verify/requirements_test.go`, beside the
   fixtures they share.
5. **Never soften a check to make your own code pass.** If one of the
   harness's own rules fires on new code here, the code is wrong. A rule that
   is genuinely too imprecise to block is reclassified advisory in the
   registry, in public, with a written rationale, and the corpus suite is the
   evidence.
