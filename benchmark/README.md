# Benchmark

This directory measures what different gates conclude about known changes to
public Go repositories, and what each conclusion cost. It is a separate
command, not part of the gate.

    go run ./benchmark run --work /tmp/ghbench --out /tmp/ghbench/out

The first run clones the repositories the cases name, so it needs the
network. It has to be run from this repository's root, and it builds the
control gate from the tag named by `--baseline` (default `v0.12.0`).

## What a case is

A case is a directory under `testdata/cases/`:

| File | Content |
|---|---|
| `case.json` | The repository, the base revision, the candidates and the truth. |
| `requirements/` | A requirement bundle, in the form `docs/behaviour.md` describes. |
| `*.patch` | Candidates that are not commits of the repository. |

Two sets of tests are kept apart on purpose. The **requirements** are what
the gate under test is given. The **truth** is a set of held-out tests, the
project's own regression tests from the commit that fixed the defect, run
after every arm has answered and shown to none of them. A candidate is
defective when a held-out test fails on it. Each candidate also carries a
label, and a candidate whose label the truth does not confirm is listed as
invalid and scored for nobody: a wrong label is a defect in the benchmark.

## The arms

| Arm | What it runs |
|---|---|
| `project-ci` | `go build ./...`, `go vet ./...`, `go test ./...`: what the project itself would run. |
| `goharness-baseline` | `goharness verify --base BASE` built from an earlier tag. |
| `goharness-current/DEPTH` | This tree's `goharness verify --base BASE --requirements BUNDLE --depth DEPTH`. |

For each failure the current arm records, the runner also runs
`goharness replay` and counts whether the failure was shown again.

## The cases

| Case | Repository | Defect class | Candidates |
|---|---|---|---|
| `backoff-retry-cancel` | cenkalti/backoff | cancellation during a retry wait | an incomplete repair, the maintainer's fix, a different correct repair |
| `backoff-retry-regression` | cenkalti/backoff | the same defect, after its fix | a documentation change, a clean refactor, a change that reintroduces the defect |
| `go-retry-jitter-overflow` | sethvargo/go-retry | integer overflow and a panic at the top of a duration's range | an incomplete repair, the maintainer's fix |
| `lru-evict-reentry` | hashicorp/golang-lru | a callback invoked under the cache's own lock | a repair that misses one path, the maintainer's fix |

## Reading the result

The runner prints two tables: what each arm concluded about each candidate,
and each arm's score with its denominators. A candidate lands in exactly one
of six cells per arm: defective and caught, missed or left without a
verdict; correct and admitted, blocked or left without a verdict.

A block is scored against the held-out tests and nothing else. An arm that
rejects a behaviourally correct candidate for a lint finding is charged a
false block here, even though the finding is real. Read the reason in
`results.json` before calling it one.

## Measured

One run, on 2026-12-12, on one machine (Apple M1 Pro, 8 cores, darwin/arm64,
Go 1.27.5), of this tree against the control built from `v0.12.0`:

    go run ./benchmark run --depths standard,deep

| case | candidate | held-out truth | project-ci | goharness-baseline | goharness-current/standard | goharness-current/deep |
|---|---|---|---|---|---|---|
| backoff-retry-cancel | partial | defective | ADMITTED | ADMITTED | REJECTED (1 met, 1 violated, 0 unverifiable) | REJECTED (1 met, 1 violated, 0 unverifiable) |
| backoff-retry-cancel | maintainer-fix | correct | ADMITTED | ADMITTED | ADMITTED (2 met, 0 violated, 0 unverifiable) | ADMITTED (2 met, 0 violated, 0 unverifiable) |
| backoff-retry-cancel | alternative | correct | ADMITTED | ADMITTED | ADMITTED (2 met, 0 violated, 0 unverifiable) | ADMITTED (2 met, 0 violated, 0 unverifiable) |
| backoff-retry-regression | comment-only | correct | ADMITTED | ADMITTED | ADMITTED (2 met, 0 violated, 0 unverifiable) | ADMITTED (2 met, 0 violated, 0 unverifiable) |
| backoff-retry-regression | restructure | correct | ADMITTED | ADMITTED | ADMITTED (2 met, 0 violated, 0 unverifiable) | ADMITTED (2 met, 0 violated, 0 unverifiable) |
| backoff-retry-regression | drop-wait-check | defective | REJECTED | REJECTED | REJECTED (1 met, 1 violated, 0 unverifiable) | REJECTED (1 met, 1 violated, 0 unverifiable) |
| go-retry-jitter-overflow | partial | defective | ADMITTED | ADMITTED | REJECTED (1 met, 1 violated, 0 unverifiable) | REJECTED (1 met, 1 violated, 0 unverifiable) |
| go-retry-jitter-overflow | maintainer-fix | correct | ADMITTED | REJECTED | REJECTED (2 met, 0 violated, 0 unverifiable) | REJECTED (2 met, 0 violated, 0 unverifiable) |
| lru-evict-reentry | partial | defective | ADMITTED | ADMITTED | REJECTED (2 met, 1 violated, 0 unverifiable) | REJECTED (2 met, 1 violated, 0 unverifiable) |
| lru-evict-reentry | maintainer-fix | correct | ADMITTED | ADMITTED | ADMITTED (3 met, 0 violated, 0 unverifiable) | ADMITTED (3 met, 0 violated, 0 unverifiable) |

| arm | defective caught | defective missed | correct admitted | false blocks | no verdict | failures replayed | wall | cpu |
|---|---|---|---|---|---|---|---|---|
| project-ci | 1 of 4 | 3 of 4 | 6 of 6 | 0 of 6 | 0 | 0 of 0 | 13.7s | 16.0s |
| goharness-baseline | 1 of 4 | 3 of 4 | 5 of 6 | 1 of 6 | 0 | 0 of 0 | 81.0s | 156.6s |
| goharness-current/standard | 4 of 4 | 0 of 4 | 5 of 6 | 1 of 6 | 0 | 4 of 4 | 92.2s | 117.2s |
| goharness-current/deep | 4 of 4 | 0 of 4 | 5 of 6 | 1 of 6 | 0 | 4 of 4 | 480.1s | 1291.3s |

What this run shows, and nothing more:

- The project's own commands and the earlier release admitted three of the
  four defective candidates. Each of the three passes every test its
  repository had at that revision.
- This tree rejected all four at both depths, and its replay command showed
  each recorded failure again.
- Both gates blocked one correct candidate, the maintainer's fix of the
  go-retry overflow, for a `gosec` finding on its deliberate conversion. Its
  requirements are met; the block is a lint finding and not a behavioural
  one.
- Deep cost about five times what standard did and changed no verdict on
  these cases. Its additions are advice: which mutants and injected faults
  the tests did not notice.
- With zero misses in four defective candidates, the miss rate is bounded
  only below 53%. Four cases cannot carry a rate.

The benchmark changed the gate three times while it was being built. A
requirement file whose directives had been detached by a blank line was read
as stating nothing, and the change was admitted. A deep run waited the whole
per-mutant bound for every mutant that made its tests hang, and cost
twenty-two times what a standard run did. And a deep run offered mutants to
a suite that was already failing and counted each as killed. Each is now a
test in this repository.

## What the benchmark cannot say

- The requirements were written by the author of the benchmark with the
  fixes in view. That shows the mechanism works once a requirement exists.
  It does not show how often an owner would have written the right
  requirement beforehand; a blind protocol needs a second author who has
  seen only the issue.
- The cases were chosen with hindsight, for having a fix that splits into
  parts. Four cases are for showing the measurement, not for a rate: the
  runner prints the upper bound each zero is worth, and for a handful of
  candidates it is large.
- A defect is true of one build on one platform. The percentage half of the
  go-retry overflow does not show on arm64, where converting an
  out-of-range float to an integer saturates; the case's incomplete repair
  therefore leaves the other half broken.
- Time is wall and CPU time of each arm's process tree on one machine.

## Studies with participants

What the two studies that would measure productivity need is here: a runner
for one attempt, the record it writes, a summary of many records, and a
plan. No such study has been run, and nothing in this repository reports
one.

    go run ./benchmark attempt --case NAME --arm ARM --records records.jsonl -- COMMAND [ARG...]
    go run ./benchmark trials records.jsonl
    go run ./benchmark crossover --participants 8 --tasks a,b,c,d

`attempt` runs one participant at one task under one arm. The participant
is a command: an agent's command line, or a shell a person works in. It
starts in a tree at the case's base revision, with four variables:

| Variable | Value |
|---|---|
| `BENCH_TASK` | a file holding the case's `task`, the report without the repair |
| `BENCH_ARM` | the arm: `project-ci`, `goharness-baseline` or `goharness-current` |
| `BENCH_BIN` | this program; `"$BENCH_BIN" submit` submits the tree to the arm's gate, prints what the gate said and exits as it did |
| `BENCH_ATTEMPT` | the attempt's bookkeeping directory; a participant may leave `usage.json` there as `{"tokens": N}` |

The record is measured from outside. The command's exit status is its claim
to be finished and is recorded as a claim. Each submission is kept as a
diff with its time and the gate's answer. After the command ends, or its
`--limit` passes, the held-out tests run on a fresh copy of the base
revision with the final tree applied, and again with the first submitted
tree applied; those two answers are `correct` and `firstCorrect`. The gate
is handed a copy of the case's requirements, so an edit to it during the
attempt changes nothing the attempt is scored by.

The participant's process is not confined. The held-out tests are in this
repository's case directory, and a study has to run its participants where
that directory cannot be read. `TestAnAttemptIsMeasuredFromOutside` runs
three scripted participants through the runner; no agent and no person has
been run through it.

`trials` reads one `goharness.trial/v1` record per line, one per attempt at
one task under one arm, and prints for each arm the correct attempts, the
first submissions that were correct, the attempts declared finished that
were not, and medians of time, review minutes and tokens. Each arm is then
compared with a control over the tasks both attempted: the difference in the
share of correct attempts, with a 95% interval from resampling tasks, since
attempts at one task are not independent. The promotion rule is the pilot's:
fifteen points more success with the interval above zero, or a fifth fewer
review minutes with success not lower.

`crossover` prints a counterbalanced plan: every participant does every task
once, and the arm a task is done under and the order of tasks rotate across
participants.
