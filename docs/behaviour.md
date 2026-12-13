# Behavioural verification

This document is the normative description of how goharness judges what a
change does, as against how it is written: protected requirements, the
evaluators that decide them, the comparison with the base revision, the
failure record, and the searches that look for counterexamples. The claims
model it feeds is in `docs/admission-model.md`; the routes past it and the
tests that close them are in `docs/threat-model.md`.

## The question

A change can compile, pass its own tests, pass every lint rule and still do
the wrong thing, because every one of those checks is satisfied by code and
tests the author of the change wrote. Behavioural verification asks one more
question: does this implementation survive a test whose expected answer the
change did not choose?

Everything below follows from keeping two owners apart. The owner of a
requirement says what must hold. The author of a change says how. The gate
runs the first against the second and reports what it observed.

## A requirement

A requirement is a Go test or fuzz function with directives in its doc
comment. The function is the evaluator. The doc comment is the statement.

```go
// Retry makes no further attempt once its context is cancelled.
//
//goharness:requirement RETRY-CANCEL
//goharness:source https://example.invalid/issues/194
//goharness:change fix
func TestRetryStopsAfterCancel(t *testing.T) { ... }
```

| Directive | Meaning |
|---|---|
| `requirement ID` | Names the requirement. Letters, digits, dots, dashes, underscores. Required. |
| `source TEXT` | Where it came from: an issue, a specification, a consumer. |
| `change fix\|refactor\|feature` | What the change is expected to do to it. See "Judgement". |
| `subject DIR` | A main package the evaluator drives as a built program. See "Standalone evaluators". |
| `budget N` | Generated inputs a fuzz evaluator asks for per seed: a count (`5000x`) or a duration (`30s`). |
| `domain a=LO..HI ...` | The finite set of inputs a fuzz evaluator is run over in full. |
| `timeout D` | The bound on one run. Default one minute. |

There is no manifest. A function that carries no `requirement` directive is
a helper. A directive in a comment that is not attached to a function, which
one blank line is enough to cause, is an error and never a smaller set of
requirements; so is a bundle that states none.

## A bundle and its three copies

A bundle is a directory of evaluator files with the fixtures and support
packages they need. Its layout mirrors the module: an evaluator in
`retry/cancel_test.go` judges the package in `retry/`. Its identity is a
SHA-256 over every file's path and bytes.

| Copy | Where | Protection | Why the change could not have written it |
|---|---|---|---|
| held-out | `--requirements DIR` | `held-out` | It is outside the tree under judgement. |
| committed | `.goharness/requirements` at the base revision | `base-revision` | The base revision predates the change. |
| approved | the working tree's copy, with `--approve-requirements DIGEST` | `approved` | An owner named its exact bytes. |
| proposed | files the change adds to `.goharness/requirements` | `none` | It could. They bind, and are reported as the change's own. |

`.goharness` begins with a dot, so the go command never builds it. The
evaluators are compiled only by the gate.

The committed copy that judges a change is the base revision's. A change
that rewrites or removes a committed requirement file is still judged by the
file as it was, and each such edit is reported as `GH-REQ-002`, which blocks
and which no project configuration can waive. The edit could not move this
verdict; it would move every later one. Adding a file is not an edit: stating
more can only make a change harder to admit. A change that deletes the whole
directory leaves the obligation in place, because the plan asks the base
revision as well as the tree.

An owner who means to change a requirement runs the gate with
`--approve-requirements` and the digest of the new bundle. That digest then
binds in place of the base revision's.

## How an evaluator runs

A linked evaluator is compiled into the package it judges with
`go test -c -overlay`. The overlay brings in the bundle's Go files and leaves
out the candidate's own `_test.go` files in that package. A test file is
compiled into the same binary as the evaluator, so one the candidate wrote
could define `TestMain`, run code before any test, or declare the helper the
evaluator meant to bring. None of that is the code under judgement.

The binary runs in a scratch directory holding the bundle's fixtures for
that package. An expected outcome therefore cannot be replaced by a file of
the same name in the tree, and the fuzzing engine, which writes a failing
input below its working directory, never writes into the tree.

The process gets an environment built for it: a path, and a home and a
temporary directory that belong to the run. It does not inherit the
operator's variables.

Results are read only from lines the testing package marked as its own
(`-test.v=test2json`). A program that prints `--- PASS` has printed a line of
output. The binary is built with the race detector where the toolchain
offers it, and the report says whether it was.

A pass also has to be confirmed. The code under judgement is in the same
process and can write the marked line itself and end the process before any
test runs. So the overlay adds one more file to a linked evaluator's binary:
a `TestMain` that, after the test framework has finished, writes the exit
code the framework reached beside a value made up for that build. The value
is in no file, argument or variable the candidate is given. A passing line
with no confirmation behind it is the state `unconfirmed`, and a requirement
whose evaluator ended that way is unverifiable. A search whose process did
not end as the engine ends one is reported as incomplete. Because a test
binary has room for one `TestMain`, a linked evaluator's package may not
declare its own; setup belongs in the evaluators, or the package names a
`subject` and is built on its own. A process whose runs all reported a pass
and which still exited with a failure, a race reported on the way out for
one, is a failure.

### Standalone evaluators

An evaluator that names a `subject` is built as a module of its own that
requires nothing, so it can import the standard library and its own
directory only. No line of the candidate is in the process that decides the
outcome. The gate builds the subject program from the tree under evaluation
and from the base revision and passes both paths:

| Variable | Value |
|---|---|
| `HARNESS_SUBJECT` | the program built from the tree under evaluation |
| `HARNESS_BASELINE` | the same program built from the base revision; unset when there is none |

This is the mechanism for black-box checks, for comparing old against new
behaviour, and for mixed-version checks: start the old server and the new
client, encode with one build and decode with the other.

## Judgement

Each requirement comes to one of three statuses. There is no fourth in
which it is assumed to hold.

| Status | Meaning | Effect |
|---|---|---|
| `met` | Its evaluator passed on the candidate. | none |
| `violated` | Its evaluator failed on the candidate. | `GH-REQ-001`, REJECTED |
| `unverifiable` | Its evaluator could not decide. | `behavioural-requirements` unproducible, INCONCLUSIVE |

The candidate's outcome decides the status. The base revision's outcome,
from the same evaluator built against the base tree, decides two other
things: the transition, and whether a declared expectation was shown.

| Candidate | Base | Transition |
|---|---|---|
| passed | passed | `held` |
| passed | failed | `fixed` |
| passed | does not build there | `new` |
| failed | passed | `regressed` |
| failed | failed | `unmet` |

A violation is a violation whether or not the base revision already failed.
A requirement is an obligation, not a finding to be grandfathered: an owner
who stated it wants to know that the candidate does not meet it.

`change` adds a condition on the base revision:

| `change` | Also required | Otherwise |
|---|---|---|
| `fix` | The evaluator failed at the base revision. | unverifiable: passing now says nothing about the defect. A requirement on API the base lacks is a `feature`. |
| `refactor` | It passed at the base revision and logged the same observations. | Not passing there is unverifiable. Different observations are `GH-REQ-003`, REJECTED. |
| `feature` | nothing | |

An evaluator that passes some runs and fails others on one build is judged
by the base revision. If the base answered the same way every time, the
instrument is steady and the unsteadiness arrived with the candidate: it is
a violation. If the base wavers too, or there is no base, it is
unverifiable. A change is never rejected on an instrument nobody could
calibrate.

Does not build against the candidate, skips itself, is absent from the
build, printed a pass the test framework did not confirm: each is
unverifiable, with the reason.

### What is exercised

A held-out bundle is exercised in full: it was handed to this run on
purpose. So are the requirements a change adds. A committed requirement is
exercised when the change reaches the package it judges, by an edit or
through an import, or when the change touched the requirement's own files.
The rest are listed under `behaviour.notExercised` with the reason. An
ADMITTED says nothing about them, and says so.

A run that carried no requirement at all says that too, in
`behaviour.statement`: the verdict then rests on the repository's own tests
and on static evidence.

## Depth, inputs and assurance

`--depth` sets how far the search goes. It never changes what counts as a
failure.

| Depth | Scenario runs | Exploration per property | Mutation |
|---|---|---|---|
| `quick` | 1 | none | first-kill path; no probe of code-only changes |
| `standard` (default) | 3 | 2000 generated inputs from one seed | first-kill path |
| `deep` | 10 | 100000 inputs from several seeds | every mutant, with fault operators, against tests and evaluators |

`--budget` and `--workers` replace the exploration figures. A count budget
is spent on the same inputs by every run: the seed is derived from the
requirement's ID, the engine runs one worker per seed, and shrinking is
bounded by a count. The count a report records is the one that was asked
for and finished, across the seeds: the engine ran at least that many, and
the figure it prints itself moves by a few from run to run. A search under a
duration budget, a search cut short, and a search that ended at a
counterexample record no count, because no figure for them is the same in
two runs.

A fuzz evaluator is run in three stages, each only if the one before
passed.

1. **Its own seeds and the edges of its argument types.** Zero, one, minus
   one, the largest and smallest value and the value past half the range, in
   every combination up to 256 inputs and one argument at a time beyond
   that. A coverage-guided search moves away from its seeds in small steps.
   Measured on an overflow that needs an operand at the top of its range, it
   ran more than a million inputs from a mid-range seed without producing
   one; the edge inputs found it before any search began.
2. **A declared domain, in full.** See below.
3. **A search**, under the budget, from each seed.

A counterexample is the input as the engine minimised and wrote it. It is
replayed on the base revision, which says whether the change introduced the
defect or failed to repair it.

### Exhaustive evaluators

A fuzz evaluator with a `domain` directive is run on every input of that
domain: each integer argument through its range, each boolean through both
values, up to 65536 inputs. It is run twice, as the cheapest witness against
the code giving different answers for one input. A domain that cannot be
enumerated, because an argument has no range or a type has no finite one, is
unverifiable; it is never sampled instead.

### What a met requirement means

| `assurance` | How it is known | What it covers |
|---|---|---|
| `observed` | A scenario ran and passed. | The runs that happened. |
| `sampled` | A property held on every generated input. | The inputs that were generated. |
| `exhaustive` | A property held on every input of its declared domain. | That domain, on this build, provided the code under test reads nothing but its arguments. |

`bounds` beside each result records the repeats, the budget, the seeds, the
execution count, the domain, whether the race detector was on, and the
timeout. A met requirement holds inside those bounds and no further.

`exhaustive` is proof by enumeration over a finite declared domain. It is
the only assurance here that is not a sample, and it is not a proof about
the program: the domain is what the owner declared, and the purity of the
code is the owner's assumption. goharness integrates no deductive verifier.
The ones that exist for Go need annotations in a specification language and
a solver toolchain, and prove a property of an annotated fragment under
their own model of the language; nothing here should be read as that.

Every obligation in the plan also carries a `basis`: `observed` (the code
ran), `inferred` (derived from types and control flow), `heuristic`
(recognised by shape and name) or `recorded` (a fact about the change). A
claim that passes is as strong as the weakest basis under it.

## The failure record

Each violated requirement produces one `goharness.failure/v1` record in
`behaviour.failures[]`. It is complete on its own.

| Field | Content |
|---|---|
| `requirement`, `statement`, `source` | What was required, and by whom. |
| `provenance` | Which copy judged: origin, location, bundle digest, protection, evaluator. |
| `classification` | `assertion`, `counterexample`, `panic`, `data-race`, `deadlock`, `timeout`, `behaviour-changed`. |
| `expected`, `observed`, `frequency` | The statement, the evaluator's own lines, and how many runs failed. |
| `boundary` | The package or program that was exercised. |
| `base`, `candidate` | Each revision and what the evaluator said of it. The candidate carries a digest of the changed files, so uncommitted work is identified. |
| `toolchain` | Go version, OS, architecture, race detector. A failure is true of a build. |
| `input` | The generated input, in the form `go test` replays, with its seed. |
| `bounds` | As above. |
| `replay` | The command that runs it again, and the same thing by hand. |
| `regression` | The files that make it an ordinary Go regression test: the evaluator, and the input as a corpus file. |
| `repair` | The files the change edited under the requirement, and what this kind of failure asks for. The requirement is never in scope. |

`goharness replay REPORT` runs recorded failures again on the current tree:
the same evaluator from the same copy of its bundle, with the same input and
bounds. It prints `REPRODUCED`, `PASSES` or `UNAVAILABLE` for each and exits
1, 0 or 2. A bundle whose digest moved since the failure was recorded is
never replayed. A replay answers for the recorded failures only; a repair is
finished by `goharness verify`.

## The tests the repository already has

A protected requirement is a test somebody wrote for the purpose and kept
where a change could not rewrite it. A repository holds many more tests than
that, and at the base revision every one of them is also something the change
did not choose. They stop being independent the moment the change edits them,
which is exactly when what they pinned is in question.

So where a change touches a test file, or a fixture a test reads, the gate
runs the base revision's suite as an evaluator nobody had to write. It checks
the base revision out a second time and copies the change into that tree,
except for test files and fixtures. What results is one real tree holding the
base revision's tests beside the change's code: what is compiled, what is
embedded, the module file, and any file the code opens while it runs are the
change's, and the tests, their fixtures, their working directory and the
paths their files were compiled under are the base revision's. The suite is
built and run there. The base revision's own test binary, built in the base
revision's worktree, is then the same in everything but the code.

A test that passed at the base revision and fails there has had its
expectation overturned. The report names it under `behaviour.baseSuite`, with
the first lines the test printed and with its fate in the change:

| `fate` | What the change did |
|---|---|
| `rewritten` | It holds a test of that name with other source, and that one passes. |
| `deleted` | It holds no test of that name. |
| `unchanged` | The test's source is as it was; a fixture, a helper or the suite's setup moved. |

Each is confirmed before it is reported: three runs of the one test on the
base revision's own build and three in the replay. A test that fails at the
base revision too, one that did not answer the same way every run, and one
the change's own suite fails as well are counted beside it and are not
findings. The mechanism is in `internal/evaluate`, which only observes; what
an observation means is decided in `internal/verify`, as for a requirement.

Two things keep this from costing a second run of every suite. Only the
tests that can answer differently are replayed: those whose own source
changed or went away, and those that mention a declaration of the test files
that did. Whatever every test starts from, a `TestMain`, an `init`, an import
made for its effect, a variable a call sets, and any fixture, reaches every
test, and then all of them run; that holds when the change adds one as much
as when it edits one, because an added `TestMain` is how a suite is made to
pass on code that changed. And a package whose test files and fixtures the
change left alone is not replayed at all, because the change's own run of it
is the base revision's suite.

An API change leaves some base tests unable to compile. Those are taken out
of the build and listed under `notCompiling`, together with everything in the
test files that mentions what was taken out, so that no test is left to
compile against another declaration of the same name and mean something
else; a method takes its type with it. The rest still run. A suite is never
rebuilt around its own `TestMain`, `init`, imports or variables set by a
call: without them it would be a different suite.

The finding is `GH-WEAK-005`, advisory. What it reports is a fact about two
revisions; whether the change was meant to move that expectation is not
something a run can know. The admission model says how a repository makes it
blocking.

## Mutation, faults and evaluator strength

The mutation check asks whether the tests observe what the change wrote. Its
counts add up: every mutant the operators could produce (`candidates`), the
ones selected under the cap (`mutants`), and for each selected mutant exactly
one of ran (killed or survived), not built, timed out, not run. Whether a
survivor is equivalent to the original is not decided and no count claims it.

On the default path one kill settles a package. That shows a defect can be
noticed there, not how many would be, and the report says so beside the
number of mutants nobody ran. `--depth deep` runs every one, several at a
time, against the package's own tests and then the tests one import away.

Operators, beside the comparison, boolean and returned-error ones:

| Operator | Change |
|---|---|
| `error-branch` | A branch that handles an error is disabled. |
| `cancellation-check` | A branch that tests `ctx.Err` or `context.Cause` is disabled. |
| `cancellation-case` | The `<-ctx.Done()` case of a select is made never ready. |
| `negation` | The condition of an `if` that no other operator changes is negated: `if !ok` becomes `if ok`. |
| `fault-error` (deep) | A call through a selector that returned success returns an injected error. |
| `fault-status` (deep) | An HTTP response is turned into a 503. |
| `fault-duplicate` (deep) | A delivery-shaped call is performed twice. |
| `fault-cancel` (deep) | A call is handed a context that is already cancelled. |

The fault operators leave the code alone and make what it calls misbehave.
A surviving one is `GH-FAULT-001`: either the code is meant to absorb that
failure and no test says so, or no test would notice the day it happens. It
is advice. So is `GH-MUT-003`, a logic mutant that survived an exhaustive
run.

A change that edits tests is held to the result (`mutation-signal`): no kill
at all is `GH-MUT-001` and blocks. A change that edits code and no test gets
the same search as a probe (`mutation-probe`): what it finds is advice and
what it could not find out is in the counts. `--depth quick` skips the probe.

On a deep run each requirement that is met is also shown deliberately wrong
versions of the code the change wrote in its package. An evaluator that
passes on every one of them is `GH-REQ-004`: it may assert too little to
have been evidence. `strength` beside the result holds the counts.

## Path analysis

`resource-flow` follows three kinds of value through each function's control
flow, on SSA, and reports `GH-FLOW-001` where one reaches a return neither
released nor handed on.

| Kind | Acquired by | Released by |
|---|---|---|
| transaction | a call named `Begin...` whose result has `Commit` and `Rollback` | either of them, directly or deferred |
| lock | `Lock` or `RLock` on a `sync.Mutex` or `sync.RWMutex` | the matching unlock on the same lock |
| file | `os.Open`, `os.Create`, `os.OpenFile`, `os.CreateTemp` | `Close` |

It works from types, not names, and from paths, not from whether a word
appears in the function. The branch on which the acquisition's own error is
not nil acquired nothing; so does the branch on which the value itself is
nil.

It is deliberately incomplete, and `coverage.flow` says where. A value that
is returned, stored, captured, or passed to another call is counted as
`handedOn` and never reported. A lock some other function releases without
having taken it is held across calls by design and is counted the same way.
A lock reached through an index or a merged pointer is `untracked`. A
package that does not type-check, or whose SSA cannot be built, is
`skipped`. A finding means the analysis kept hold of the value from the
acquisition to the return. Silence means released, or let go of, and the
counts are what tells the two apart.

The rule is advisory and experimental. On the labelled file in its tests it
finds every leak and nothing else, where the syntactic rule `GH-SQL-001`
misses a rollback that is missing on one path and misfires on a method named
`Begin` that begins no transaction.

## Searching beyond a verification

`goharness explore` runs only the search stage, under a larger budget, and
writes a `goharness.exploration/v1` document. `--shard I/N` takes one part of
the search's jobs, each job being one requirement from one seed, so that N
machines can each take a part. `--merge` folds the parts into one document
whatever order they are given in, and refuses parts of different bundles,
revisions or budgets. `--corpus DIR` writes each counterexample where its
evaluator's package looks for it; with `DIR` set to a bundle's root they
land in the bundle and the next verification replays them.

A search is an input to a decision, not one. It writes nothing a
verification reads until an owner puts a counterexample in a bundle.

`goharness candidates --base REV REF...` judges several revisions against
one copy of the requirements and prints them side by side: the same
evaluators, built from the same bytes, compared with the same base. The
candidate that is chosen still has to pass `goharness verify`.

## Writing evaluators for failures at a boundary

An evaluator is ordinary Go. The standard library already holds what it
takes to put a failure in front of code and say what should happen, and
`internal/evaluate/testdata/orders` is a worked example: a small service, a
bundle of nine requirements for it, and a test that holds the bundle to
catching each defect with the requirement written for that boundary and no
other.

| Failure | How the example produces it | What it asserts |
|---|---|---|
| server error, then success | a transport that answers from a script | the later answer is returned, after exactly that many requests |
| transport failure | the same transport returning an error | it is retried |
| retry exhaustion | a script that never recovers | an error, after exactly the attempts allowed |
| an answer that will not change | a 404 | one request |
| cancellation during a wait | `testing/synctest`, an hour of backoff, a cancel after a minute | the call returns at that minute, with no further request |
| duplicate delivery | a fuzz function that decodes bytes into deliveries | the balance equals the sum over distinct messages |
| a statement that fails mid-transaction | a recording `database/sql` driver | one rollback, nothing committed, the failure returned |
| a commit that fails | the same driver | the failure is returned, not success |
| worker shutdown | `testing/synctest` and a cancelled context | the worker has returned, and what it applied before is kept |

Three properties make these evaluators steady enough to judge by. Time is
virtual, so an hour of backoff costs nothing and a test never sleeps. The
double is written for the boundary, so the expected outcome does not come
from the code under test. And each asserts an exact count or an exact
state, which is what lets a wrong implementation fail it.

The fault operators of a deep mutation run ask the complementary question
from the other side: with a failure injected where the changed code crosses
a boundary, does any test notice?

## Limits

- A linked evaluator runs in one process with the code it judges. Code that
  prints a passing result and leaves is caught, because the confirmation
  carries a value it was not given. Code that reads its own executable to
  find that value, or reaches into the testing package's state, is outside
  what an in-process check can exclude. `GH-REQ-005` reports the plain forms
  of asking: `testing.Testing`, a lookup of a test flag, a read of a
  verifier's variable. A standalone evaluator does not have this limit.
- The scratch environment keeps the operator's variables away from the code
  under evaluation. It is not a sandbox: the process can use the network and
  the file system as the user running the gate can.
- A failure is true of one build on one platform. An overflow that wraps on
  one architecture saturates on another.
- Repeating a scenario samples schedules. It does not enumerate them, and a
  passing run under the race detector covers the paths that executed.
- An owner who writes a requirement with the fix in hand has not written an
  independent one. The gate records who protects a requirement, not how it
  was arrived at.
- The base suite says an expectation moved and not whether it was meant to.
  A base test that no longer compiles against the change is named and not
  judged, which covers a change that renames what a test calls, or moves a
  function its tests use from the code into a test file, and moves the
  expectation in the same edit. A test that depends on another test having
  run first is run alone when it is confirmed, and counts as failing at the
  base revision as well.
- An expectation written in code that is not a test, a constant in a helper
  package the tests import, is the change's code and is replayed as the
  change left it.
- A fixture is known by convention: a file under `testdata`, or one named
  `*.golden`. A golden file kept elsewhere under another name is taken for
  the change's own data, and the base revision's tests then read the change's
  copy of it.
- An import counts as part of what every test starts from only when it is
  blank. A package imported by name for what importing it does is not seen.
- A package the change moved to another directory is named as moved and its
  base tests are not replayed.
