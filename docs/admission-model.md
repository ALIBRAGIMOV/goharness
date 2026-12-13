# Admission model

This document is the normative description of what goharness decides and
how: the claims model, the obligations and their producers, the risk
domains, the comparison against the base revision, the report, the debt
ledger, the policy shadow, and the command surface. `docs/architecture.md`
holds the mechanism; where the two conflict, this document wins.
`docs/behaviour.md` is the normative description of protected requirements,
their evaluators, and everything else that judges what a change does.

## The requirement

goharness exists for trustworthy admission of production-grade Go changes,
written by people or by coding agents. A change may be ADMITTED only when
every applicable quality claim has sufficient evidence. If any required
evidence cannot be produced, the result is INCONCLUSIVE; the harness never
declares a change safe by default.

There is no aggregate score. A critical failure cannot be compensated by
excellence elsewhere. The decision is a conjunction over claims, never a
weighted sum.

## Domain concepts

All live in `internal/admission` except where noted.

### TaskContract

What the change claims to accomplish. Sources, in priority order: the
`--contract FILE` flag; `goharness.task.yaml` at the repository root; the
implicit default, "this change must be admissible under the strict policy",
with no declared scope or risks.

The contract has two kinds of field. Declarations can only make the gate
stricter: a goal, a scope where the base declares none, additional risk
domains. Grants make it weaker: `allowApiBreak`, `allowPolicyEdit`, and
benchmark budgets. A change cannot widen the permissions it is judged under,
so the effective contract takes its grants from the copy committed at the
base revision, where the change could not have written them, and its
declarations from either side.

A working-tree contract asking for a grant the base does not give it gets
nothing, and the refusal is reported: the fields are listed under
`contract.ignoredGrants`, and `GH-POLICY-003` fails policy integrity so the
attempt is visible rather than silently inert. The route to a grant is the
one a person takes anyway: commit the contract in a revision that precedes
the change it authorises.

With a declared scope, files changed outside it fail the
requirements-compliance claim (`GH-SCOPE-001`).

A contract may also say what done means. `acceptance` lists tests, each a
package directory and a top-level test name, and the `acceptance-tests`
obligation is discharged only when every one of them ran in this run and
passed. One that fails, is skipped, does not exist in the build or does not
compile leaves the obligation unproducible and requirements-compliance
INCONCLUSIVE. It is missing evidence and not a finding, for two reasons. An
unfinished task is not a defect in the code. And a requirement is usually
written down before the work starts, as a test that fails at the base
revision; as a finding, that failure would be pre-existing debt and would not
block. Naming a test is a declaration, so it binds from either copy of the
contract, and an entry the base revision committed stays in force when the
working tree rewrites the list or deletes the file. The report marks each
entry `committed` or not, which tells a requirement somebody set from one the
change set for itself.

Without a scope or an acceptance test the claim is NOT_APPLICABLE: the gate
then says whether a change is safe to admit and nothing about whether it is
the change that was asked for.

### QualityClaim

One claim per applicable dimension per run: the dimension, a state (PASS,
FAIL, INCONCLUSIVE, NOT_APPLICABLE), the fingerprints of the evidence that
supports or violates it, the obligations that could not be produced, and one
sentence of reason.

- PASS: every obligation for the claim was produced and shows no
  required-severity violation.
- FAIL: at least one required-severity violation exists.
- INCONCLUSIVE: an obligation could not be produced.
- NOT_APPLICABLE: the risk profile does not activate the dimension.

### RequiredEvidence

A named obligation: a stable kind (`race-clean`, `mutation-signal`,
`bench-delta`, `api-compat`, `change-visible`, and so on), the producer that
discharges it, and the claim it supports. The plan is the closed set of
obligations; an obligation with no produced result forces INCONCLUSIVE on
its claim, never PASS.

Each obligation also carries a `basis`, which says how its producer knows
what it reports: `observed` (the code ran and this is what it did),
`inferred` (derived from types and control flow without running anything),
`heuristic` (recognised by the shape and names of the source) or `recorded`
(a fact about the change itself). A claim that passes is as strong as the
weakest basis under it, and `--explain-plan` prints the basis beside each
obligation.

### RiskProfile

The risk domains a change touches, derived from the change set plus the
contract's declared risks. Any hit activates the domain:

| Domain | Detection |
|---|---|
| concurrency | the diff adds or edits `go` statements, channel operations, `sync` or `sync/atomic` usage, mutex or wait-group fields |
| network | changed code uses `net`, `net/http`, `net/rpc` or gRPC import paths |
| persistence | changed code uses `database/sql` or known driver and ORM import paths; a file under a `migrations` directory changed |
| public-api | exported declarations added, removed or re-signed in a non-internal, non-main package |
| tests | any `_test.go` changed |
| hot-path | benchmarks exist in the changed packages, or the contract declares hot-path |
| dependency | `go.mod`, `go.sum`, `go.work`, `go.work.sum` or `vendor/modules.txt` changed |

Detection is AST-based on head for Go files and path-based for everything
else; every changed file reaches detection. False activation costs extra
checks; false non-activation costs trust, so detection errs toward
activation.

### VerificationPlan

Built by the risk-aware planner: start from the obligations that apply to
every change, add each active domain's obligations, map every obligation to
a check, and emit the deterministic DAG. Base checks mirror head checks with
one narrowing: the base runs a test package only where head's own run of it
produced a test failure or a leak, because those are the only rows a base
result can reclassify, and it runs them the way head did, leak detector
included. `--explain-plan` prints the plan; the report embeds it.

### AdmissionDecision

The verdict, every claim with its state and reason, the evidence set, the
unmet obligations, and `sufficientForCompletion`, which is true only for an
admission gate (`verify`, `audit`) whose verdict is ADMITTED and always
false for `fast`. The decision rule, exactly:

1. any applicable claim FAIL: REJECTED, exit 1;
2. else any applicable claim INCONCLUSIVE: INCONCLUSIVE, exit 2;
3. else ADMITTED, exit 0.

Advisory findings never change the verdict; they are reported inside the
claims that own them.

## Quality dimensions and their evidence

| Dimension | Applicability | Evidence producers |
|---|---|---|
| requirements-compliance | contract or protected requirements present, else N/A | scope conformance against the declared scope; the contract's acceptance tests; protected behavioural requirements, each run on the change and on the base revision (`docs/behaviour.md`) |
| correctness | always | compile, `go vet`, `go test`, correctness-class linters, change visibility |
| simplicity | always | native complexity, nesting and length metrics on changed functions; forwarding-layer and sole-implementation scans (advisory); `go fix` modernizers (advisory) |
| maintainability | always | maintainability deltas base/head; `go fix` migration analyzers; deprecations without a `//go:fix inline` directive (advisory) |
| architecture | always | layout policy: banned package names, internal boundaries, the project's dependency-direction rules |
| appropriate-reuse | always | native clone detection over changed code, advisory first |
| concurrency-safety | concurrency risk | `go test -race` on affected packages; the goroutine-lifecycle scan; the runtime goroutine-leak profile read by an injected `TestMain` |
| bounded-resources | always; stricter under concurrency or network risk | the path analysis of transactions, locks and files (`resource-flow`, advisory); under risk: goroutine spawn in an unbounded loop, `time.After` in a loop, variable-sized buffered channels, `http.Client` without a timeout |
| reliability | always; stricter under network risk | errcheck and errorlint class, panic-in-library scan, the `go fix` address-format analyzer; network risk adds timeout, cancellation and bounded-retry scans |
| test-effectiveness | always; stricter under tests risk | `GH-TEST-*` natives; a declared test that did not run (`GH-WEAK-006`); tests risk adds the anti-weakening comparison, the base revision's tests replayed against the change (`GH-WEAK-005`, advisory) and mutation evidence; a change that edits code and no test gets the mutation check as an advisory probe |
| performance | hot-path risk | base/head benchmark comparison with `-benchmem` |
| security | always; scan under dependency risk and in audit | gosec-class linters; the embedded vulnerability scanner |
| operability | network or persistence risk | context propagation, shutdown and cleanup heuristics, resource closing |
| policy-integrity | always | the suppression scanner in every dialect, exception validity, the policy guards, generated-file edits (advisory), the worktree guard |

## Obligations by domain

- concurrency changes require race evidence, goroutine-lifecycle evidence and
  leak evidence;
- hot-path changes require base/head benchmark and allocation evidence;
- network changes require timeout, cancellation and bounded-retry checks;
- persistence changes require transaction pairing and migration evidence;
- test changes, and changes to a fixture under `testdata`, require
  anti-weakening evidence, the base revision's suite replayed against the
  change, and mutation evidence;
- a run that carries protected requirements requires every one the change
  reaches to be met: one it breaks fails requirements-compliance
  (`GH-REQ-001`), one that cannot be decided leaves it INCONCLUSIVE, and an
  edit to a committed requirement fails it (`GH-REQ-002`) until its owner
  approves the new bytes;
- public-API changes require compatibility evidence: an export-surface diff
  through `go/types` between base and head, where a removal or an
  incompatible signature fails unless the base contract grants
  `allowApiBreak`;
- dependency changes require vulnerability-scan evidence in `verify` as well
  as in `audit`, at base and at head, and produce `GH-DEP-001`, advisory, for
  every direct requirement head's `go.mod` carries that base's did not. A
  vulnerability is one finding per vulnerability and module, placed on the
  `go.mod` line that selects the vulnerable version (the `toolchain` line for
  the standard library) and named without the call sites that reach it. The
  message carries their count, the first of them, and the first fixed
  release; where a module release fixes it, `fix.command` is the `go get`
  that reaches it.

If a producer cannot run or cannot find a measurable subject, the owning
claim is INCONCLUSIVE. Missing evidence is never downgraded to PASS.

## An empty change is no change

A diff that holds nothing, in this module or outside it, produces the
`change-visible` obligation as unproducible with the reason that nothing
differs between the base revision and the working tree. The verdict is
INCONCLUSIVE and `sufficientForCompletion` is false. A document that called
an empty diff admitted would certify work the gate never saw, which is what
an agent verifying against the commit it just made, or against a tree it
never edited, would present as completion. A change that touches no Go file
is still a change: it is judged and admitted like any other. `audit` judges
the repository and is not subject to this rule.

## Mutation evidence

Scope: the functions the diff changed, located by mapping head hunks to
their enclosing declarations. The worktree is never written; mutants are
temporary files applied with `go test -overlay`.

Mutants are generated deterministically, ordered by file and offset: flipped
relational operators, swapped boolean literals, `return err` replaced with
`return nil`, a branch that handles an error or tests for cancellation
disabled, the condition of any other `if` negated when it has no comparison
to flip, and the cancellation case of a select made never ready. The default
budget is at most sixteen mutants per run, spread across the changed packages
first and across each package's files second, so that a change of nineteen
packages is sampled as nineteen packages rather than as its alphabetically
first one, sixty seconds per mutant and five minutes in total, with tests run
only in the mutated package and its direct importers.

On the default path mutants go to the tests nearest them first, and a
package is left alone once one of its mutants has been killed. One kill
answers the obligation, but ending the whole pass there would admit a wide
change on one mutant in its first package. The pass carries on into the other
changed packages, so `coverage.mutation` states in how many of them a test
was seen to notice a defect (`packages`, `packagesNoticed`); a single-package
change still costs one test run. After the first kill a package whose mutant
ran out of time is left alone as well. The wider search over importers runs
only when nothing near any mutant noticed it, and a mutant whose wider search
runs out of time is dropped rather than reported as a survivor.

One kill shows that a defect can be noticed in a package. It does not show
how many would be, and the counts are kept so that nobody has to take it for
more: `candidates` is every mutant the operators could produce, `mutants`
the ones selected under the cap, and each selected mutant is exactly one of
`ran` (`killed` or `survived`), `unbuilt`, `timedOut` or `notRun`.
`unmutatedTargets` counts the changed functions no operator found anything to
change in. Whether a survivor is equivalent to the original is not decided,
and no count claims it. The text report prints the number of mutants nobody
ran beside the number killed.

`--depth deep` replaces the first-kill path: up to 240 mutants, at most
three minutes each and forty-five in total, every one offered to its
package's tests and then to the tests one import away, several at a time,
and folded in mutant order so the report does not depend on which finished
first. Each package's tests are first run once unmutated, and a mutant of
that package is given ten times that measurement plus twenty seconds, never
more than the three minutes: a mutant that makes a two-second suite hang is
given up on in under a minute and counted as timed out, neither killed nor
survived. A package whose tests fail with no mutant applied is offered none:
a mutant that fails them shows nothing, so its mutants are counted as not
run and never as killed. It adds
the operators that inject a failure at a boundary instead of a defect in the
code: a call through a selector that returned success returns an injected
error, an HTTP response becomes a 503, a delivery-shaped call is performed
twice, a call is handed a context already cancelled. Survivors of a deep run
are advice: `GH-FAULT-001` for a fault nothing observes, `GH-MUT-002` for a
package none of whose mutants was noticed, `GH-MUT-003` for one site the
tests miss in code they otherwise watch.

Outcomes where the change edits tests (`mutation-signal`): a killed mutant
is the signal that tests observe the change; mutants surviving both passes
with no kill anywhere fail test-effectiveness (`GH-MUT-001`); a budget
exhausted before any mutant ran, no tests covering the mutated packages, or
every survivor unconfirmed is INCONCLUSIVE with the reason naming which. A
mutant that did not build is neither a kill nor a survivor, and a change
where no mutant compiled is INCONCLUSIVE. Where a kill in one package
admitted the change, a mutant that survived the tests of its own package, in
a package where no mutant was killed, is reported as `GH-MUT-002`, advisory
and experimental: only that package's own tests were tried, and the finding
says so.

A change that edits code and no test gets the same search as a probe
(`mutation-probe`). There is no edited test to hold to account for the
answer, so nothing it finds blocks and nothing it could not find out is a
gap: survivors are `GH-MUT-002` as advice, and the counts carry the rest.
`--depth quick` skips the probe.

A change that edits no function body, or whose functions offer the operators
nothing to damage, has nothing a test could fail to notice: the obligation is
discharged and `coverage.mutation` records zero targets or zero mutants, so a
reader sees the shape of what was discharged. Reporting it unproducible made
a test-only change and a one-line accessor into changes nobody could finish.

## Test failures: pre-existing and flaky

A test failing at both base and head is pre-existing debt by the ordinary
comparison, identified by its package and top-level test name rather than by
its output, and does not block a change that did not cause it.

A test failing at head is re-run once, alone, before it becomes evidence. A
test that fails twice is a defect. A test that passes on the second run has
established nothing either way: it produces no evidence, the obligations
that run was carrying go unproducible with the test named, and the verdict
is INCONCLUSIVE rather than a rejection of an innocent change. Output
carrying a race detector report is exempt: a race seen once is a race.

## Goroutine-leak evidence

Where the change touches concurrency, every affected test package that does
not declare a `TestMain` receives one through a build overlay. It runs the
package's tests and, when they pass, reads the Go runtime's
`goroutineleak` profile: a goroutine blocked on a channel, lock or select
that nothing reachable can ever wake. It reads it again while other
goroutines remain, with pauses doubling up to 128 milliseconds, because a
goroutine that has not run yet has not parked yet. A non-empty profile fails
the package,
and the finding (`GH-LEAK-001`) is identified by the site that started the
goroutine and carries the functions it is parked in. One site is one finding
however many packages reached it.

A package with its own `TestMain` cannot be injected. When the change
touched it, the leak obligation is INCONCLUSIVE with the remedy spelled out;
elsewhere in the closure it is a coverage gap named in
`coverage.leakInjectionBlocked`, because telling the author of a change to
edit three packages they never opened is an instruction nobody follows. A
toolchain without the profile makes the obligation unproducible with the
version named.

## Generated code

A generated file the change leaves alone is exempt from every scanner. A
generated file the change rewrote is judged in full, because the marker is a
claim its author controls; the edit itself is reported as `GH-POLICY-002`,
advisory, worded as what was observed and no more.

No delta is computed across generated code. A function there is identified
by a name the generator chose, and regeneration renumbers names, so a
maintainability delta between two functions that are not the same function
is not a measurement. Maintainability deltas and duplication pass over files
carrying the header.

## Anti-weakening evidence

The comparison over changed test files measures the shape of every test at
both revisions: how many times it can fail, whether it skips, and the
numeric bounds it asserts. Assertions removed (`GH-WEAK-001`), a skip added
(`GH-WEAK-002`), a test deleted (`GH-WEAK-003`) and a tolerance widened
(`GH-WEAK-004`) are required violations; a renamed or rewritten test that
moves its assertions rather than removing them is not.

A test file is measured as the build the gate runs sees it. One a build
constraint excludes, by a `//go:build` line or by a platform suffix in its
name, runs no tests, so its functions are not shapes of the suite whatever
the file says; a constraint typed above a failing test is the test's
deletion, and is reported as one.

## A test that did not run

`go test` reports a package by the exit status of its test binary. A binary
whose `TestMain` never calls `m.Run`, or that an `init` ends, exits zero with
no test started, and one whose `TestMain` narrows the run starts only some.
The test producers therefore compare two lists: the tests the build declares,
and the top-level tests the run reported starting. Declared means a `Test`
function, a fuzz target, or an example that states its output, read from the
source of the files the go command compiles for this configuration. A
declared test that did not start is `GH-WEAK-006`, required. Where none of a
package's tests started it is one finding named by the package; otherwise
each silent test is its own.

The finding is produced at the base revision too, and the base revision runs
the tests of any package that has one at head. A suite gated on an
environment the run does not have is then pre-existing at both and does not
block, whether or not the change adds a test to it; a suite the change
stopped is new and does. Only a package whose binary did not reach its own
end is left out: it did not build, or it died inside a test, and has said so
as a failure.

A run under the race detector does not compile a test file constrained to
builds without it. Such a run is followed by a plain run of the packages that
hold one, and both count.

## Pinned expectations: the base suite

The shape of a test says whether it can still fail. It does not say whether
what the test expected still holds: an expected value rewritten from 6 to 8,
a golden file regenerated, a row dropped from a table, a helper that asserts
less, a `TestMain` added to put the old behaviour back for the tests alone,
all leave every count as it was. The `pinned-expectations` obligation answers
that by running the tests the base revision had.

It runs where the change touched a test file in any way, or moved a fixture.
A fixture is known by convention: a file under a `testdata` directory that no
package compiles in, or a file named `*.golden`.

The replay happens in a tree of its own. The base revision is checked out a
second time, and every changed file that is not a test file and not a fixture
is copied into it or removed from it as the change did. That tree is the base
revision's tests and fixtures with the change's everything else: its code,
what it embeds, its module file, the data its code reads while it runs. The
suite is built and run there, and the base revision's own binary is built and
run in the base revision's worktree, so the two differ in the code and in
nothing a test can see of where it is. Neither the working tree nor the
worktree the base revision is judged in is written.

A test that fails in the replay is run three more times there and three times
at the base revision. It is an overturned expectation, `GH-WEAK-005`, when it
passed every run at the base revision and failed every run in the replay, and
the change's own suite does not fail it. The finding carries what the base
test reported and what the change did to the test: rewrote it, deleted it, or
left it as it was and moved something it reads.

What is replayed is what can differ. A test whose own source, and every
declaration of the test files it mentions, is the same at both revisions is
the same test in the change's suite, which already ran it; only the tests
that are not are replayed. Source is compared byte for byte with its comments
and with the imports of its file. A method marks its type. Anything every
test starts from (`TestMain`, an `init`, an import made for its effect, a
variable set by a call) replays the whole suite when the two revisions hold
it differently, and that includes one the change adds; so does a fixture.
`behaviour.baseSuite` records which it was. The replay runs under the run's
deadline and has no limit of its own while there is one, so a base suite
that takes long takes that long; a count of how far a stopped suite had got
would differ from the next run's and is not reported.

The other outcomes are counted and never findings: a test that fails at the
base revision too pinned nothing; one that did not answer the same way three
times on either build is unsteady; one the change's own suite also fails is a
test failure and is reported as that. A test that ran nothing in the replay
is counted under `skipped` and is not held: one that skipped itself, and one
that passed with every one of its subtests skipped, which the testing package
calls a pass. A test that needs a service, or a tool the checkout does not
track, does that in the replay tree, and what it pins was not looked at. A
base test that no longer compiles
against the change is left out and named under `notCompiling`, with every
declaration of the test files that mentions what was left out, so that
nothing compiles against another declaration of the same name; a method goes
with its type. `TestMain`, `init`, an import and a variable set by a call are
never left out, and a suite that needs one of them removed is not replayed.

The rule is advisory and experimental. An overturned expectation is what an
intended change of behaviour looks like and what a regression looks like after
its test was edited, and the run cannot tell which. A repository that wants
the finding to stop a change raises it in `goharness.yaml`:

    rules:
      - id: GH-WEAK-005
        classification: required

That file is read from the base revision, so a change cannot raise or lower
it for itself, and an intended change then takes a recorded exception.

## Benchmark evidence

Benchmarks run in the packages the change edited, not across the closure,
at base and head, with `-benchmem`, a fixed `-benchtime` of 100ms and three
samples each, interleaved between the two revisions so that the machine's
load cannot masquerade as a regression.

Time is a regression only when the medians differ by more than the budget
(default 15%) and the budget is still exceeded under the most conservative
pairing the samples permit, head's fastest against base's slowest. Allocation
counts are deterministic, so the budget alone decides there (default 10%).

A slowdown the first sampling shows is a question and not yet a finding. That
sampling runs every benchmark of the packages at one revision and then at the
other, so one benchmark's turns on the two sides are tens of seconds apart,
with the run's other checks at work beside them; among many benchmarks, one
meets the machine's load at head on every turn and at base on none. Each
benchmark the first sampling names is therefore measured again by itself,
five samples a side, where a turn takes about a second and both revisions see
the same load. That measurement says one of three things:

- **slower**: every head sample is slower than every base sample, which on
  unchanged code is one ordering in 252, and the medians are apart by more
  than the budget. This is the finding.
- **within**: the medians are within the budget. The first sampling met load,
  and the benchmark is cleared.
- **spread**: the medians are apart and the samples overlap. That neither
  confirms nor clears, so the benchmark is measured again, up to three times.
  One that never settles leaves the claim INCONCLUSIVE, as does one that
  cannot be measured again at all: a slowdown seen once is not passed
  because the machine was too busy to look twice.

The price is a slowdown that exists only while the package's benchmarks run
together, through state one of them leaves for the next: measured alone it
does not show, and it is not reported.

The pairing rests on each side's spread, so a benchmark compares only when it
came back with every sample on both sides. `go test -json` can deliver one
result line as two events, the name and then the numbers, and each
benchmark's output is joined until its line ends before it is read. A
benchmark short of samples anyway is not compared: the claim is INCONCLUSIVE
with the counts, never decided by the one reading that arrived.

A benchmark that panics or fails is named from the event stream, skipped,
and its package run again, so one broken benchmark costs its own measurement
rather than every measurement of its package. One that fails at both
revisions is reported as `GH-PERF-003`, advisory, and the benchmarks that run
judge the change; one that ran at base and fails at head is the change's
doing, and the claim is INCONCLUSIVE naming it.

## Scopes and commands

- `goharness verify`: change admission. The diff plus its reverse-dependency
  closure, base/head comparison, the full claims model. The command an agent
  finishes with.
- `goharness audit`: repository audit. The whole codebase at head, every risk
  domain active, the vulnerability scan and repository-wide race detection,
  no base comparison. `--baseline` records the run's blocking findings as
  acknowledged debt after the run completes.
- `goharness fast`: a developer-loop aid over changed packages and their
  direct dependents. It never produces an admission decision; its JSON
  carries `sufficientForCompletion: false`.

### What a change reaches

The scope of `verify` starts from the files the change touched and follows
what is built or tested from them.

- A Go file of a package selects that package and every package that depends
  on it. The graph is loaded with the tests: a test file's imports are edges,
  and a directory that holds tests and no other code is a package, tested
  though never built.
- A file a package is compiled from that is not Go, which is what its code
  embeds and its assembly and C sources, selects that package the same way.
- Any other file selects the tests of every package at or above its
  directory; a file under a `testdata` directory also those of every package
  below the directory that holds it; and any file is placed with the source
  that spells it in a string: its own name anywhere in one, or a directory on
  its path written as a path. Spelled by a test file, it selects that
  package's tests. Spelled by other code, it is read by that package while it
  runs, and the package counts as changed, dependents included.
- A program the change reaches, by an edit or through anything it imports,
  selects the tests that spell its directory as the end of a path, since a
  test runs a program and cannot import it.
- `go.mod`, `go.sum`, a workspace file, the vendor directory, and a file of
  another module this one is built from out of a working tree (a directory
  `replace`, another module of the workspace) put every package in scope, for
  the build, vet and the linters as well as the tests.
- A changed file none of this places is listed in `coverage.unplacedFiles`
  and chose no test. A changed Go file no package compiles is still the
  `change-visible` obligation, unproducible.

Changed paths are read from git as they are; a name outside ASCII is the
file's name and not git's quoted spelling of it.

### The base revision

The base is an explicit `--base`; else the merge-base with the default
branch; else, when HEAD is on the default branch and the working tree
carries uncommitted work, HEAD itself; else the parent commit. On a shared
clone the commit before HEAD is somebody else's work, and judging it as part
of the working tree blamed a change for debt it never wrote. The report
records which rule applied under `change.baseOrigin`.

### A module the base revision does not hold

A module that was created by the change, or sits in a directory nobody has
committed yet, has no go.mod at its path in the base revision. It is judged
against an empty base: no base worktree is built, nothing is pre-existing or
fixed, every finding is new, and `change.newModule` is true. The obligations
that measure a difference from what the base held (the API it exported, the
tests it ran, the benchmarks it measured, the functions it had) have no
subject and are not planned; mutation and the dependency delta still are.

A module the base revision holds in another directory is not new. Judged as
new it would lose every comparison against the code it was, so no comparison
is attempted: `change.movedFrom` names the base directory, `change-visible`
is unproducible, and the verdict is INCONCLUSIVE with the remedy of
committing the move on its own and verifying the change against that commit.

### A failure the base revision has in another way

A finding present at both revisions is pre-existing. For a test failure the
pairing is by the test's name, and it stands only where the base revision
shows the same failure: the two descriptions agree once numbers and
directories are taken out. The base revision is judged in a clean checkout,
without what git does not track, so a test that needs an ignored file or a
submodule's content fails there for want of it. A failure of another kind at
head is then left `unattributed`, with both descriptions in the row, and the
`base-comparison` obligation is unproducible: nothing shows the failure
predates the change. A base revision whose `go.mod` builds the module from a
directory of the working tree, by an absolute path, is not judged at all.

### A base that could not be judged

When a base comparison is due and a check fails at the base revision, the
comparison does not happen, and the findings at head have no state. Judging
them on their own, as in a run that never had a base, turns every finding in
the reverse-dependency closure into a blocker the moment one tool cannot
start at the base revision, and rejects a change for rows in files it never
opened.

What is known without a base is what the change wrote. A finding on a line
the change added cannot predate it, and one the run could not place is the
change's as everywhere else: both are `new` and block. Every other finding is
`unattributed`. An unattributed finding does not block and is not forgiven; a
required one adds `base-comparison` to its claim's missing evidence, so the
claim is INCONCLUSIVE, and `summary.unattributed` counts them. The failure
itself is listed in `failures[]` with a reason that begins `at the base
revision:`, because the same check ID at head calls for a different repair. A
run in this state is never ADMITTED: the comparison that did not happen
leaves its own obligations unproduced, and `maintainability-delta` is planned
whenever a base exists.

### Narrowing the directory-local checks

A package directory whose judged files are byte-identical at base and head
produces identical findings from any check that reads only that directory,
and identical findings pair in the comparison. In `verify`, and only where a
comparison will happen, such a check examines only the directories the
change touched, on both sides. Two conditions bound this: the check must
read one directory and nothing else, and none of its rules may be
ungrandfatherable. Which leaves the metrics scan, `gofmt` and `goimports`;
`goimports` narrows only when `go.mod` and `go.sum` are untouched. The base
side is handed the head run's answer, and a moved file is two directories.

### Renames

The change set keeps the source path git reports for a rename, and the base
evidence set is realigned into head's coordinates before the two are
compared. A move whose source lies outside the module is an addition. The
base test scope follows renames too.

## The agent completion protocol

An agent must never finish after only `fast`. Completion requires:

    goharness verify --agent

`--agent` emits the decision as one `goharness.report/v2` JSON document on
stdout, moves the human report to stderr, sets `sufficientForCompletion`
true only for an ADMITTED admission gate, and includes the full claim table.
Exit codes are unchanged. The protocol ships as an agent skill (see
`docs/agent-contract.md`), installed by `goharness setup` for the current
user and by `goharness skill install --project` for a repository.

The document carries what a repair loop needs without a second command:
`blocking` on every finding; every undischarged obligation under
`unproducible` with its reason and remedy; `contract.authenticated` and
`ignoredGrants`; `fix.command` where a tool can state the fix, for the
mechanical rules and every `GO-FIX-*` finding; `coverage.mutation`; and
`summary.debtInChangedFiles`.

## Report-to-report comparison

`goharness diff OLD.json NEW.json` compares two reports on fingerprint
identity and emits the `goharness.diff/v1` document. It reads no repository,
no git history, no cache and no network. It reports what was fixed,
introduced and remaining, blocking split from advisory, grouped by
consequence class and rule, with the verdict transition and every claim that
moved. Its exit codes are its own: 0 when nothing blocking was introduced, 1
when it was, 2 when a report could not be read. Reports of different
modules or modes are compared with `subjectMismatch: true`; reports of
different evidence scopes are refused unless `--allow-scope-mismatch`,
because that comparison is arithmetic rather than a burn-down.

## The shape of the document

**Consequence classes.** Every rule carries one of `silent-loss`,
`unsafe-behavior`, `structural`, `hygiene`, and every finding carries its
rule's class. `evidence[]` is sorted by class before rule, file, line and
fingerprint, so position is triage order. The class is triage data and
never verdict data.

**Remedy classes.** Where one rule covers several remedies, the finding
carries `remedyClass`; `GCL-errcheck` is the standing case, where the callee
names the remedy and anything unrecognised is `domain-write`, a lost write
nothing observes.

**`summary`.** Counts over the whole final evidence set: `total`,
`blocking`, `advisory`, `new`, `preexisting`, `fixed`, `unattributed`, the maps
`byConsequence`, `byRule`, `byDimension`, `byRemedyClass`, `byFile`, and
`debtInChangedFiles`, the pre-existing advisory findings per edited file on
lines the change did not write.

**`coverage`.** What the verdict rests on: the packages and files judged,
the generated files exempted, the test packages, `leakInjectionBlocked`,
`localScanNarrowed` with the directories examined, `baseTestPackages`,
`mutation` with the counts described under "Mutation evidence", `flow`
with what the path analysis followed, released, reported, handed on, could
not name and could not build, and `unplacedFiles`, the changed files that
chose no test because no package is built from them or sits above them. A
verdict whose scope is invisible is not auditable.

**`behaviour`.** Always present. `statement` is one sentence on what the
verdict rests on for behaviour, and says so plainly when the run carried no
protected requirement. `failures[]` holds one complete
`goharness.failure/v1` record per requirement the change breaks, first,
because they are the work. `requirements[]` holds every exercised
requirement with its status, transition, assurance and bounds;
`notExercised[]` the ones the change did not reach; `bundles[]` each copy
that judged and what protects it; `drift` the committed requirement files
the change touched; `problems[]` any bundle that could not be used.
`baseSuite` is what the base revision's own tests said about the change's
code: `suites[]` one entry per package replayed, with counts that add up, and
`overturned[]` one entry per test that passed before and fails on this code
while the change's own suite does not show it, with its `fate`, `class` and
`observed` lines. Both lists are empty when the change touched no test and no
file a test reads. `docs/behaviour.md` describes every field.

**Two axes on every finding.** `state` says whether the base revision
already carried it: `new`, `preexisting`, `fixed`, `unattributed` where a
comparison was due and the base could not be judged, or empty where no
comparison was due. `origin` says how close it sits to the code the change
wrote:

| origin | meaning |
|---|---|
| `added-line` | the line falls inside a `+` hunk of the diff |
| `changed-file` | the file is in the diff, the line predates the change |
| `changed-package` | the package holds a changed file, this file is not one |
| `untouched` | anywhere else in the reverse-dependency closure |
| empty | there was no diff to attribute against |

The axes are orthogonal. `new` plus `untouched` is a package the change
broke without editing, and it blocks. `preexisting` plus `changed-file` is
debt in a file the author is in, counted and not shown. A finding with no
file is placed by its package's directory. A finding the run cannot place
stays unplaced, and everything downstream treats unplaced as the change's.
`origin` never enters a fingerprint. A repository-wide run places
nothing: an audit answers for the repository, and its origins are empty.

**Rendered views.** `--evidence` selects the rows `evidence[]` carries and
`evidenceScope` records the answer:

| mode | carries |
|---|---|
| `full` | every finding the run produced |
| `diff` | everything blocking, everything `new` or `fixed`, everything on an added line, and anything unplaced |
| `new` | everything blocking, plus `new` and `fixed` |
| `top` | `full`, cut to `--evidence-limit` (default 100) in consequence order |

`verify` defaults to `diff`; `audit` and `fast` default to `full`.
`evidenceTruncated` and `evidenceOmitted` are always present. No view ever
drops a row whose `blocking` is true, so a view changes how much a reader
reads and never what they have to fix, and every omitted row stays
addressable through `goharness explain FINGERPRINT --report FILE`.

## What blocks

    blocking = required && (state == new
                            || state == uncompared
                            || (state == preexisting
                                && ungrandfatherable
                                && origin is added-line or unplaced))

A required finding blocks unless the base revision already carried it, or
nobody could say whether it did: an `unattributed` finding never blocks and
keeps its claim INCONCLUSIVE instead. The
ungrandfatherable core, the four suppression rules, the two policy guards
and `GH-COMMENT-001`, blocks on a pre-existing finding too, but only on a
line the change wrote. A suppression the change adds is new and blocks
wherever it is; one it rewrites or moves sits on an added line and blocks;
one it leaves as it found it is the repository's debt, reported beside the
change, counted per file, and rejected by an audit, where no ledger may
acknowledge it. Enforcing the core across every file a change opened made a
legacy repository unable to admit anything: the author of a change could
neither fix a directive they did not write nor except it, because the
exception is a policy edit no change may grant itself.

## Identity a producer states

A finding is named by its message reduced to the part that says which
finding it is. That is right for a scanner whose message is the finding and
wrong for a producer whose message carries a timestamp, a goroutine dump or
a generated key. `evidence[].identity` is what such a producer states, and
the fingerprint uses it in place of the message: a test failure is its
package and top-level test, a leak is its site, an API break is its symbol,
a broken benchmark is its package and name. The volatile text stays in
`message`.

## Mechanical fixes

Where the harness can perform a rule's remediation itself, the finding
carries `fix.command` naming `goharness fix --rule ID`, beside the `gofmt`,
`goimports`, `go mod tidy` and `GO-FIX-*` commands that already appear
there. `goharness fix` is a write command: no verification command can
reach it, its rewrites work on parsed syntax so string literals are
untouched by construction, `--dry-run` prints a diff, and admission
re-verifies afterwards. A fix is a convenience, never evidence.

## The acknowledged-debt ledger

`goharness.debt.yaml` at the module root, in a restricted shape with its own
parser: `schema: 1`, `recordedAt: <revision>`, then `entries:` of
`fingerprint` with `rule` and an optional `file`. Unknown keys are an error.

`goharness audit --baseline` runs the audit and then writes the file, in the
command layer, after the run has returned; the exit code is the audit's own.
An INCONCLUSIVE run records nothing, because its finding set is not a
complete enumeration. Only the copy committed at HEAD has any effect; the
working-tree copy is read by nothing, and the file is a policy file for
`GH-POLICY-001`, so the commit that records it is visible to review. A
finding the committed ledger names is marked `preexisting` and nothing else
changes, which is why an entry for an ungrandfatherable rule has no effect
whatever it says. `verify` ignores the ledger: it has a real base revision.
An audit that read a ledger carries a `baseline` block with `recordedAt`,
`entries`, `stillPresent`, `fixedSince`, `new` and `unbaselineable`, and the
text report prints the burn-down on one line.

## The policy shadow

An audit of a repository that carries its own `.golangci.yml` or
`.golangci.yaml` emits an additive `policyShadow` block: what that
configuration hides from itself, measured against the strict pack, with
counts attributed from the run's own evidence. It is a report section and
never a claim: the same tree with and without a configuration reaches the
same verdict. Only positively recognised shapes are reported (linters the
strict pack requires that the configuration disables, exclusion rules aimed
at test files, `errcheck` without `check-blank`); silence means "not
detected", never "not present". `docs/adopting-alongside-golangci.md` is the
operator-facing companion.

## Coordinates and invocation invariance

Every path leaving `internal/change` is module-relative, in slash form. Git
is asked for repository-relative paths and the module prefix is stripped
once, at ingestion; the prefix comes from `git rev-parse --show-prefix`. A
changed file the repository contains and the module does not is reported
under `change.outsideModule`.

Evidence is a function of (repository, revision, policy, database). No
check reads process-global state. The toolchain that judges the standard
library is resolved once through the runner, in the module, under the
sanitised environment, recorded as `versions.goStdlib` and keyed into the
base-evidence cache. Below the module's declared toolchain floor the
vulnerability obligation goes unproducible naming both versions.

## A tool fault is never a code fact

A deliberate toolchain exclusion and an unresolvable path leave a check
through different channels. The first is a coverage gap reported against the
repository. The second ends the check as a failure attributed to goharness,
and the obligation it leaves says so and points at `failures[]`. A check the
run's own deadline cut short is attributed to goharness, names the check,
and says what to raise.

## Pack coherence: proven-error-free encodes

The strict pack enables `errcheck` with `check-blank`, so a discarded
`_ = json.Marshal(v)` is a required finding. goharness does not enable
`errchkjson` and will not special-case it: suppressing one linter on the
strength of another's proof is reasoning the configuration cannot express.
The compliant shape is a helper that owns the check once; a repository that
prefers the discards records a scoped, expiring exception for
`GCL-errcheck`. What it must not do is add an inline suppression.

## Diagnostics

Diagnostic logging uses `log/slog`. The logger is constructed once in
`internal/cli` and injected explicitly; no package-level logger. Stdout is
reserved for reports; every log line goes to stderr. The default level is
WARN; `-v` enables INFO (per-check start and finish with durations), `-vv`
DEBUG (commands, scope sizes); `--log-json` switches the handler from text
to JSON. Attributes are structured (`slog.String("check", ...)`), never
formatted into the message, and the scheduler logs through `LogAttrs` so a
disabled level costs no allocation. Logging is diagnostics only: nothing
decision-relevant exists solely in a log.

## Process lifecycle

- The root context comes from `signal.NotifyContext` on SIGINT and SIGTERM;
  every check, runner and external process hangs off it, and the reason an
  interrupted run reports names the signal.
- External commands use `exec.CommandContext` with `Cmd.Cancel` sending
  SIGINT first, `Cmd.WaitDelay` escalating to SIGKILL, and their own process
  group, so linter workers and test children die with the parent.
- On the first signal: cancel, drain in-flight checks, run the cleanup
  stack, then report INCONCLUSIVE and exit 2. A second signal aborts
  immediately with exit 130; `doctor` reports a worktree that abort left
  behind and offers the removal command.
- `--timeout` (default 20m for `verify`, unlimited for `audit`) maps
  `context.DeadlineExceeded` to INCONCLUSIVE for the owning claim, never to
  REJECTED; the worktree guard runs on its own short deadline afterwards so
  a timed-out run still states the true worktree state.
- `--jobs N` bounds how many checks run at once.

## CLI

- `goharness` with no arguments prints structured help: purpose, command
  table, flags, the exit-code table, the agent protocol, two examples.
- Every command supports `-h` with a usage line, flag documentation and
  examples; `goharness help contract` documents the task contract and
  `goharness help requirements` the form of a protected requirement.
- Unknown commands and rule IDs suggest the nearest valid name.
- Colour on a TTY only; `NO_COLOR` and `--no-color` disable it. Progress on a
  TTY for long phases, erased before the final report; `--quiet` reduces
  output to the verdict line.
- The human report leads with the verdict, the claim table, the evidence
  counts, the slowest checks past a minute, the mutation line, the scope
  note and the debt line, then the behaviour block (each requirement with
  its status, and for a broken one what was observed, where to repair and
  the replay command), then findings grouped by claim, then the smallest
  set of actions that would flip each failing claim.
- `verify`, `audit` and `fast` take `--requirements DIR`,
  `--approve-requirements DIGEST`, `--depth quick|standard|deep`, `--budget`
  and `--workers`. A deep run has no default timeout.
- `replay REPORT` runs the behavioural failures a report recorded again on
  the current tree and exits 0, 1 or 2 for passes, reproduced or
  unavailable. `explore` searches the fuzz requirements under a larger
  budget, optionally one shard of the search, and merges shards.
  `candidates --base REV REV...` judges several revisions against one copy
  of the requirements. None of the three is an admission gate.
- `doctor` prints a check table with an exact remediation per failure, and
  exits 2 when it found one. One of its checks is a probe: it lints a small
  synthetic module with the pinned linter under the toolchain on PATH,
  because a linter that matches its pin can still be unable to read what a
  newer Go compiles, and then every run is INCONCLUSIVE. An agent skill that
  is not installed is marked optional and never as a failure: a machine that
  only runs the gate has no agent to install it for.
- `stats` adds up the run records: runs by verdict and mode; tasks, where a
  task is the verify runs of one module against one base revision up to the
  first ADMITTED; how many tasks were admitted and how many on the first
  run; the median number of runs and the median time; and the blocking
  findings of each task's first run by rule and consequence, counted once
  however many runs the repair took. A record holds counts, rule IDs, the two
  revisions, the toolchain and the time, and no file name or message.
- `--json` is available on every verifying command and is schema-stable;
  timing lives in a dedicated block excluded from determinism comparisons.
