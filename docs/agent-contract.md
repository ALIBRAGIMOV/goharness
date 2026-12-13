# The agent contract

goharness is the completion protocol for coding agents. The interface is the
CLI: documented exit codes and one versioned JSON document. There is no
server to run and no protocol to speak. What an agent has to know, the
completion protocol, the Go engineering standard the gate enforces, the order
to read the report in, what each INCONCLUSIVE remedy means, and the routes it
must never take, ships with the binary as an agent skill.

## The skill

`goharness setup` installs the skill for the current user, where Claude
Code and Codex read skills from:

```
~/.claude/skills/goharness/SKILL.md     Claude Code
~/.agents/skills/goharness/SKILL.md     Codex
```

`goharness skill install --project` writes the same two files under the
repository root, into `.claude/skills/` and `.agents/skills/`, so that a
commit carries the protocol to every checkout and to cloud sessions that
never see a developer's home directory. This repository commits its own
copies, and a test keeps them byte-identical to the text the binary ships.

`goharness skill print` writes the skill to stdout for any other agent
harness. A copy goharness wrote is replaced by every newer release; a file
goharness did not write is left alone and named, and `--force` replaces it.
`goharness doctor` reports the state of both copies.

The skill is in the Agent Skills format: a `SKILL.md` with `name` and
`description` in its frontmatter and nothing tool-specific, so the same file
serves both agents. Its `description` is what makes an agent load it when a
task in a Go module is being finished, a report is being read, or a rule ID
comes up.

## The instruction-file fragment

For an agent that reads none of those locations, one section in the
instruction file it does read (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`) is
enough. Copy it as it is.

---

```markdown
## Completion protocol

Every task ends the same way:

    go build ./... && goharness verify --agent

Run it once, after the last edit; it already contains gofmt, vet, go fix,
tidy, golangci-lint, the tests under the race detector, benchmarks and
mutation. If the bridge you run commands through times out before a large
repository finishes, add `--report report.json` and run it detached.

The task is complete only when the verdict is ADMITTED and
`sufficientForCompletion` is true. Resolve every FAIL and every INCONCLUSIVE
claim in the JSON document. `goharness fast` is a loop aid; it is never
sufficient to finish. A detached or wrapped job ends with the wrapper's exit
status, not the gate's: the verdict is in the report.

## Write to the standard

Write Go to the standard the gate enforces: Effective Go, Go Code Review
Comments, Go Test Comments, Go Doc Comments, the Google Go Style Guide, and
the Uber Go Style Guide at the commit goharness pins. `goharness skill print` prints the full standard,
each line tied to the rule that checks it; `goharness explain RULE-ID` prints
what one rule defends and the compliant pattern where one exists.

## Reading the report

In `--agent` mode stdout is exactly one `goharness.report/v2` document and the
human report goes to stderr. If the run could not start, stdout is empty and
the exit code is 2, so check the exit code before parsing. Read this first;
it is everything a repair needs and the same size on any repository:

    jq '{verdict, sufficientForCompletion,
         claims: [.claims[] | select(.state == "FAIL" or .state == "INCONCLUSIVE")
                  | {dimension, state, reason}],
         behaviour: {statement: .behaviour.statement, failures: .behaviour.failures,
                     overturned: .behaviour.baseSuite.overturned},
         unproducible, failures,
         blocking: [.evidence[] | select(.blocking) | {ruleId, file, line, message, fix}]}' report.json

Work the document in this order:

1. `sufficientForCompletion` - the task may be called done only when it is
   true.
2. `claims[].state` - FAIL: fix it. INCONCLUSIVE: produce the evidence named
   in `claims[].missingEvidence`, which is a different job.
3. `behaviour.failures[]` - a protected requirement the change breaks. Each
   record is complete: `statement` is what must hold, `observed` what
   happened instead, `input` the generated input where there is one,
   `repair.scope` the files to look in, and `replay[0]` the command that
   shows it again. Repair the code, run that command until it prints
   PASSES, then verify. The requirement is never in scope: the copy that
   judges you is one you cannot write, and an edit to a committed one is
   GH-REQ-002. `behaviour.statement` says what the verdict rests on when
   there are no requirements at all. `behaviour.baseSuite.overturned[]`
   lists the tests that passed before the change and fail on its code though
   your own suite passes, found by running the base revision's tests with its
   fixtures. Name each one to the person you report to if the task was to
   change that behaviour; repair the code if it was not.
4. `unproducible[]` - why an obligation could not be discharged, each with the
   `remedy` that would produce it. A requirement that could not be decided
   is here, under `behavioural-requirements`, with the reason for each.
5. `failures[]` - a tool that could not run, with a `hint`; never a statement
   about the code.
6. `evidence[]` - already in consequence order: silent-loss, unsafe-behavior,
   structural, hygiene. Work it in that order. `blocking: false` is advisory
   or pre-existing debt and does not have to be fixed. `state` says whether
   the base revision already had the finding, and `unattributed` means the
   base could not be judged: not yours to fix, and the claim stays
   INCONCLUSIVE until the failure marked `at the base revision` is cleared.
   `origin` says how close it sits
   to what you wrote (`added-line`, `changed-file`, `changed-package`,
   `untouched`). `new` plus `untouched` is a package the change broke without
   editing, and it blocks.
7. `evidence[].fix.command` - the exact command that closes that finding.
8. `summary.debtInChangedFiles` - pre-existing findings in files you edited,
   on lines you did not write; the repository's debt, not this change's.

`verify` renders the diff view by default: every blocking row, every new or
fixed row, every row on a line you wrote. `evidenceOmitted` counts what it
withheld, and no view withholds a blocking row. `goharness explain RULE-ID`
explains any rule; `goharness explain FINGERPRINT --report r.json` explains
one finding.

## The base revision

The change is the diff from the base revision to the working tree: the
merge-base with the default branch; HEAD when you are on the default branch
with uncommitted work; the parent commit once everything is committed. Work
on a branch or pass `--base REV` naming the commit your work started from,
and never choose a base that shrinks the change. An empty diff is
INCONCLUSIVE, not admitted.

## Never do these

- **Never write an inline suppression** (`//nolint`, `//lint:ignore`,
  `#nosec`, `//revive:disable`). They are mandatory findings that no
  configuration, exception or baseline can silence. One you add, rewrite or
  move rejects the change. Fix the code instead.
- **Never soften the gate to make a change pass.** Editing `goharness.yaml` or
  `goharness.debt.yaml` is reported as GH-POLICY-001, and a permission a
  change grants itself in the working tree is ignored and reported as
  GH-POLICY-003. If a rule is genuinely wrong, say so and stop; the exception
  is a person's commit, never yours.
- **Never weaken a test to pass it**, and never exclude a test file with a
  build constraint: the deletion is reported.
- **Never keep a test from running.** A `TestMain` that does not call
  `m.Run` or an `init` that ends the process leaves declared tests that
  never started, and each one blocks (GH-WEAK-006).
- **Never move an expectation to fit the code.** A rewritten expected value,
  a regenerated golden file or a replaced test does not hide the change: the
  base revision's tests run against your code with the base revision's
  fixtures, and each one that now fails is reported (GH-WEAK-005).
- **Never unlist a requirement.** A test named under `acceptance:` in
  `goharness.task.yaml` binds until it passes; an entry committed at the base
  revision stays in force when the line or the file is deleted.
- **Never edit a protected requirement to pass it.** The files under
  `.goharness/requirements` are judged from the base revision's copy, so an
  edit changes nothing in this run and is reported as GH-REQ-002. You may add
  a requirement; you may not rewrite or remove one. If a requirement is
  wrong, say so and stop: changing it is its owner's decision.
- **Never make code behave differently under test.** Branching on
  `testing.Testing`, a test flag or a verifier's variable is reported
  (GH-REQ-005), and a repair that special-cases the one recorded input fails
  the next search, which starts from the same seed and finds the next one.
```

---

## Context for whoever adopts this

**On-ramps, for a repository that does not pass yet.** Three, in the order
they usually matter:

- `goharness fix --rule ID` applies the mechanical remediation for the rules
  whose fix a tool can state exactly. Rewrites work on parsed syntax, so a
  string literal containing the same text as a comment is untouched by
  construction. `--dry-run` prints a diff.
- `goharness audit --baseline` records today's blocking findings as
  acknowledged debt in `goharness.debt.yaml`. It is a ratchet, not a
  discount: only the committed copy counts, the ungrandfatherable core is
  never in it, and the report carries the burn-down.
- [docs/adopting-alongside-golangci.md](adopting-alongside-golangci.md) is
  the guide for a repository that already runs its own golangci-lint
  configuration.

**Progress accounting.** `goharness diff before.json after.json` compares two
reports by fingerprint and states what was fixed, introduced and remains. It
exits 1 when blocking evidence was introduced and 2 when a report could not
be read. A supervisor that wants to verify an agent's account of its own
progress runs that rather than reading the account. `goharness stats` adds up
the record every run leaves in the local cache: verdicts, how many tasks were
admitted on the first run, how many runs the others took, and what blocked
them first.

**Saying what done means.** The gate judges whether a change is safe to admit.
Whether it is the change that was asked for is the contract's to say: commit
a `goharness.task.yaml` that names the acceptance tests before handing the
task over, failing if need be, and the agent cannot finish until they pass.

**Saying what correct means, where the agent cannot rewrite it.** An
acceptance test is the agent's own test under a name you chose. A protected
requirement is a test the agent could not have written the answer to: commit
it under `.goharness/requirements` before handing the task over, or keep it
outside the workspace and pass `--requirements DIR`. Mark it
`//goharness:change fix` and the gate also checks that it fails before the
work and passes after. The agent gets back one record per broken
requirement, with what was observed and the command that replays it; it
does not get a way to edit the requirement.
[docs/behaviour.md](behaviour.md) is the full description.

**Several attempts at one task.** `goharness candidates --base REV A B C`
judges several branches against the same copy of the requirements and
prints them side by side, which is what choosing among attempts needs. The
one you choose still has to pass `goharness verify`.

**Why the fragment says "never".** The threat model of this gate is the
operator: an agent optimising "pass with minimum effort" reaches for the gate
before it reaches for the code, and every mechanism that stops it is in
[docs/threat-model.md](threat-model.md). Stating the rules up front is
cheaper for everyone than having the gate refuse the attempt afterwards.
