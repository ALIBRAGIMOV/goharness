package cli

import (
	"maps"
	"strings"
)

const usageText = `goharness - trustworthy admission of production-grade Go changes

A change is ADMITTED only when every applicable quality claim has sufficient
evidence. Missing evidence is INCONCLUSIVE, never a pass.

Commands
  verify        admission gate: the diff, its reverse dependencies, the base
                revision, protected requirements, and the full claims model
  audit         repository audit: the whole codebase at head, every risk domain
  fast          developer loop aid over changed packages; NOT an admission gate
  replay        run the behavioural failures a report recorded again
  explore       search protected properties for counterexamples, in shards
  candidates    judge several revisions against the same requirements
  setup         provision the pinned tools and the vulnerability database once
  tools update  refresh the vulnerability database and re-provision moved pins
  fix           apply one rule's mechanical remediation (writes files)
  explain       explain a rule ID, or a finding by fingerprint with --report
  diff          compare two reports: fixed, introduced, remaining, by identity
  doctor        report the environment, tool pins, cache, and stale state
  stats         what the recorded runs add up to: verdicts, first-pass rate, time
  skill         print the agent skill, or install it for Claude Code and Codex
  help, version this text, "help <command|contract|requirements>"; the pins

Flags for verify, audit and fast ("goharness help <command>" lists the others)
  --json              emit the goharness.report/v2 document
  --agent             machine protocol: JSON on stdout, human text on stderr
  --report FILE       write the JSON document to FILE, not to stdout
  --dir DIR           any directory inside the module to verify (default ".")
  --base REV          explicit base revision (verify only)
  --contract FILE     task contract (default: goharness.task.yaml, else implicit)
  --requirements DIR  protected requirements kept outside the tree
  --depth D           quick, standard or deep; --budget and --workers refine it
  --timeout DURATION  wall-clock budget (default 20m; audit and deep unlimited)
  --jobs N            checks to run at once (default: one per CPU)
  --explain-plan      print the obligation set and exit
  --no-cache          recompute the base snapshot; reuse and record nothing
  --evidence MODE     full, diff, new or top (verify defaults to diff)
  --quiet, --no-color the verdict line only; never colourise (NO_COLOR too)
  -v, -vv, --log-json INFO, then DEBUG diagnostics on stderr, JSON with --log-json

Exit codes (verification commands; "goharness help diff" gives diff's own)
  0   ADMITTED       every applicable claim has sufficient evidence
  1   REJECTED       at least one applicable claim failed
  2   INCONCLUSIVE   evidence was missing, or a tool could not be trusted
  130 aborted        a second interrupt stopped the run immediately

Agent protocol
  Finish a task only via "goharness verify --agent". Stdout is then one
  goharness.report/v2 JSON document and the human report goes to stderr. If the
  run cannot start (no module, unknown flag) stdout is empty and the exit code
  is 2, so check it before parsing.

  Work the document in this order:
    sufficientForCompletion  the task may be called done only when it is true
    claims[].state           FAIL: fix it. INCONCLUSIVE: produce the evidence
                             named in claims[].missingEvidence
    behaviour.failures[]     a requirement the change breaks: expected,
                             observed, .repair.scope, and .replay to see it again
    unproducible[]           why an obligation could not be discharged, each
                             with .remedy, the action that would produce it
    evidence[].blocking      true stops admission; false is advisory or
                             pre-existing debt and does not have to be fixed
    evidence[].origin        added-line, changed-file, changed-package or
                             untouched; new plus untouched still blocks
    evidence[]               consequence order: silent-loss, unsafe-behavior,
                             structural, hygiene; work it so, never by count
    evidence[].fix.command   the exact command that closes that finding
    summary, coverage        counts of the whole run; what it left out; a
                             narrowed evidence[] declares evidenceOmitted
    failures[]               a tool that could not run, each with .hint; a
                             failure is never a statement about the code

  "goharness explain RULE-ID", or FINGERPRINT with --report, explains any
  finding. "goharness fast" and "goharness replay" are never sufficient.
  "goharness setup" provisions tools once; verification never installs anything
  or uses a network.

Examples
  goharness verify --agent --report report.json
  goharness verify --agent --requirements ../requirements --depth deep
`

func commandUsage(command string) string {
	if text, ok := perCommandUsage()[command]; ok {
		return text
	}
	return usageText
}

// hasCommandUsage reports whether a help topic exists.
func hasCommandUsage(command string) bool {
	_, ok := perCommandUsage()[command]
	return ok
}

// perCommandUsage holds every help topic. Topics outnumber commands: the task
// contract is a file format an agent has to get right and has nowhere else to
// be documented at the terminal.
func perCommandUsage() map[string]string {
	usage := verificationUsage()
	maps.Copy(usage, behaviourUsage())
	maps.Copy(usage, provisioningUsage())
	maps.Copy(usage, referenceUsage())
	usage["update"] = usage["tools"]
	return usage
}

// verifyUsage is its own constant because it is the topic an agent reads
// first and the longest of them; inlining it made the map that holds every
// verification topic too large to read.
const verifyUsage = `usage: goharness verify [--agent] [--json] [--report FILE]
                        [--dir DIR] [--base REV] [--contract FILE]
                        [--requirements DIR] [--approve-requirements DIGEST]
                        [--depth D] [--budget B] [--workers N]
                        [--evidence MODE] [--timeout D] [--jobs N] [--explain-plan]
                        [--no-cache] [--quiet] [--no-color] [-v|-vv] [--log-json]

Admission gate. Verifies the diff plus its reverse dependency closure,
compares evidence against the base revision, and produces the full claim
table. This is the command an agent must finish with.

The report is about the change. Every finding carries two axes. state says
whether the base revision already had it: new, preexisting, fixed. origin says
how close it sits to the code this change wrote:

  added-line       on a line this change wrote
  changed-file     in a file it edited, on a line that predates it
  changed-package  in a package holding a file it edited, in another file
  untouched        anywhere else in the reverse dependency closure

--evidence selects which of them the report carries. verify defaults to diff:
everything blocking, everything new or fixed, and every finding on a line this
change wrote. Debt that predates the change in a file it edited is counted per
file, in summary.debtInChangedFiles and on one line of the text report, rather
than listed. full prints everything, new prints only what the change moved,
and top prints full cut to --evidence-limit. Every mode keeps every blocking
row, so a narrower report changes how much there is to read and never what
has to be fixed; evidenceScope names the view and evidenceOmitted counts what
it withheld.

--report FILE writes the JSON document to a file and leaves the stream for the
human report, which is what an editor or agent bridge with a short timeout
needs.

Reverse dependencies stay in scope whatever the report shows, because a change
in one package can break another it never opened. Such a finding is new and
untouched, and it blocks.

Rules that block even on a finding the base revision already had, inline
suppressions above all, do so on the lines this change wrote: one it adds,
rewrites or moves rejects the change. One that predates the change, in a file
it edited or anywhere else, is reported as debt and rejects an audit instead.

The base revision is the merge-base with the default branch; on the default
branch itself it is HEAD while the working tree carries uncommitted work, and
the parent commit once everything is committed. --base names it explicitly,
and the report records which applied. A commit cannot change, so base
evidence is cached and reused; --no-cache recomputes it and must reach the
same verdict.

A task contract narrows scope or records a permission: see
"goharness help contract".

Protected requirements are Go tests the change could not rewrite: the ones the
base revision commits under .goharness/requirements, and the ones a directory
named with --requirements holds outside the tree. Each is run against the
change and against the base revision. One the change breaks is GH-REQ-001 and
rejects it, with a record in behaviour.failures[] that "goharness replay" runs
again. An edit to a committed requirement is GH-REQ-002 until its owner passes
the new bundle's digest to --approve-requirements. See "goharness help
requirements".

--depth sets how far behavioural evidence searches and never what counts as a
failure: quick runs each scenario once and explores nothing; standard, the
default, repeats scenarios and explores each property from one seed under a
count of inputs, so two runs spend the same computation; deep repeats more,
explores from several seeds, runs every mutant with the fault operators, and
has no default timeout. --budget (5000x or 30s) and --workers replace the
exploration figures.

Examples
  goharness verify --agent
  goharness verify --base HEAD~3
  goharness verify --evidence full
  goharness verify --agent --report report.json
  goharness verify --contract task.yaml --json
`

func verificationUsage() map[string]string {
	return map[string]string{
		"verify": verifyUsage,
		"audit": `usage: goharness audit [--agent] [--json] [--dir DIR] [--timeout D] [--jobs N]
                       [--baseline] [--quiet] [--no-color] [-v|-vv] [--log-json]

Repository audit. Evaluates the whole codebase at head with every risk
domain active, adding vulnerability scanning against the provisioned
database snapshot and repository-wide race detection. No base comparison:
every finding is judged on its own, except the debt an accepted ledger
already records.

The debt ledger (goharness.debt.yaml)
  --baseline records this audit's blocking findings as acknowledged debt,
  after the run, in goharness.debt.yaml at the module root. It is a ratchet,
  not a discount:

    * only the copy committed at HEAD counts, so a change can never baseline
      itself; an uncommitted ledger changes nothing;
    * editing the file is an edit to the gate and is reported as
      GH-POLICY-001 like any other edit to the policy;
    * the mandatory core (inline suppressions, the policy guards, generated
      prose) is never recorded and never silenced by any ledger;
    * the bar for anything the ledger does not name does not move, and the
      report carries a baseline block with the burn-down.

  An INCONCLUSIVE run records nothing: its finding set is not a complete
  enumeration. "verify" ignores the ledger entirely; it compares against a
  real base revision.

The policy shadow
  Where the repository carries its own .golangci.yml or .golangci.yaml, an
  audit also reports what that configuration hides from itself, measured
  against the strict pack. It is a report section only: it never changes a
  claim, the verdict, or the exit code.

Examples
  goharness audit
  goharness audit --json > audit.json
  goharness audit --baseline && git add goharness.debt.yaml
`,
		"fast": `usage: goharness fast [--agent] [--json] [--dir DIR] [--timeout D] [--jobs N]
                      [--quiet] [--no-color] [-v|-vv] [--log-json]

Developer loop aid over changed packages and their direct dependents.
It is NOT an admission gate: its JSON always carries
sufficientForCompletion: false. Finish with goharness verify --agent.

Examples
  goharness fast
  goharness fast --json
`,
	}
}

func provisioningUsage() map[string]string {
	return map[string]string{
		"setup": `usage: goharness setup [--platform OS-ARCH] [--no-skill]

Provisions everything this machine is missing: the pinned golangci-lint
release, verified against its checksum before extraction, an initial
vulnerability database snapshot, and the agent skill, installed where Claude
Code and Codex read skills from (--no-skill leaves it out; "goharness help
skill" has the paths). Idempotent, so running it twice downloads nothing the
second time.

Together with "goharness tools update" and "goharness skill install" this is
the only command that reaches the network or writes outside the repository.

Environment
  GOHARNESS_CACHE            where tools and snapshots live
  GOHARNESS_GOLANGCI_LINT    an explicit golangci-lint binary, checked against
                             the pinned version and checksum like any other

Examples
  goharness setup
  GOHARNESS_CACHE=/opt/goharness-cache goharness setup
`,
		"skill": `usage: goharness skill print
       goharness skill install [--project] [--dir DIR] [--force]

The agent skill: the completion protocol, the report's reading order and the
routes an agent must not take, in the Agent Skills format that Claude Code
and Codex read. "goharness setup" installs it for the current user; this
command prints it, or installs it for a repository.

  print       write the skill to stdout
  install     write it where the agents read it:
                ~/.claude/skills/goharness/SKILL.md   Claude Code
                ~/.agents/skills/goharness/SKILL.md   Codex
              --project writes the same two paths under the repository root
              found from --dir (default "."), where a commit carries them to
              every checkout and every cloud session
  --force     replace a file at one of those paths that goharness did not
              write; without it such a file is named and left alone

A copy goharness wrote is replaced by every newer release, so the protocol an
agent follows is always the one the installed binary enforces.

Examples
  goharness skill install
  goharness skill install --project && git add .claude .agents
  goharness skill print
`,
		"tools": `usage: goharness tools update [--platform OS-ARCH]

Refreshes the vulnerability database snapshot and re-provisions any tool
whose pin has changed. The snapshot is replaced atomically: a failed update
leaves the previous snapshot in service.

Examples
  goharness tools update
`,
	}
}

func referenceUsage() map[string]string {
	return map[string]string{
		"explain": `usage: goharness explain RULE-ID
       goharness explain FINGERPRINT --report FILE

Prints the registry entry for any rule the harness can emit: GH-*, GCL-*,
UBER-*, and GO-* (including the GO-FIX-* analyzers). Unknown IDs suggest the
nearest match. Rules whose remediation has a shape worth copying also print a
compliant pattern.

Given an evidence fingerprint and the report it came from, prints that one
finding (rule, location, message, consequence, remedy class, state, whether it
blocks) followed by the rule's entry. This is what makes a truncated report
usable: every row it omits is still resolvable by its fingerprint.

Examples
  goharness explain GH-SUPPRESS-001
  goharness explain GCL-errcheck
  goharness explain 3f2a91c4d0b7e615 --report report.json
`,
		"diff": `usage: goharness diff [--json] [--no-color] [--allow-scope-mismatch]
                      OLD.json NEW.json

Compares two goharness.report/v2 documents on fingerprint identity and reports
what was fixed, what was introduced, and what remains, split blocking from
advisory, grouped by consequence class and then by rule. It also states the
verdict transition and every claim that moved.

Fingerprints are content-based and carry no line numbers, so a finding keeps
its name across unrelated edits: this measures repair rather than movement.
It reads nothing but the two files: no git, no cache, no worktree, no network.

Exit codes, which are NOT the verification exit codes
  0   nothing blocking was introduced; fixed and remaining findings are fine
  1   the newer report carries blocking evidence the older one did not
  2   a report could not be read, parsed, or is not goharness.report/v2

Two reports of different modules or modes are still compared, with a warning
line and subjectMismatch: true, because refusing would hide the mismatch
rather than state it.

Two reports written under different --evidence scopes are refused with exit 2,
because that comparison is arithmetic rather than a burn-down: rows the
narrower one never carried come out as repairs nobody made.
--allow-scope-mismatch reads the counts as the mechanical comparison they are.
A truncated report says so too, and the comparison then covers the rows it
carries rather than the whole run.

Examples
  goharness verify --agent --json > before.json
  goharness verify --agent --json > after.json
  goharness diff before.json after.json
  goharness diff --json before.json after.json > burndown.json
`,
		"fix": `usage: goharness fix --rule RULE-ID [--dry-run] [--dir DIR]

Applies the mechanical remediation for one rule across the module. This is a
write command: no verification command can reach it, and admission still
re-verifies afterwards, so a fix is a convenience and never evidence.

  --rule RULE-ID  the rule to fix; without one, the supported rules are listed
  --dry-run       print a unified diff and write nothing
  --dir DIR       directory inside the module to fix (default ".")

Rewrites work on parsed syntax, so a string literal that contains the same text
as a comment is untouched by construction rather than by a pattern that tries to
tell them apart. Files that do not parse are left alone; so are testdata,
vendor, and directories beginning with a dot or an underscore.

Examples
  goharness fix --rule GH-COMMENT-001 --dry-run
  goharness fix --rule GH-COMMENT-001
`,
		"doctor": `usage: goharness doctor [--dir DIR]

Reports the toolchain, git, module, golangci-lint discovery and pin match,
the go fix analyzer set this toolchain registers, the embedded vulnerability
scanner and its database snapshot, the cache root and size, and stale
goharness worktrees, with the exact command that fixes each problem. Doctor
only reads the cache; it never writes it, and its output is never colourised.

Exit codes: 0 healthy, 2 problems found.

Examples
  goharness doctor
`,
		"stats": `usage: goharness stats [--days N] [--module PATH] [--json] [--clear]

Adds up the run records: every verify, audit and fast run that was not given
--no-cache leaves one small file under runs/ in the cache, holding the verdict,
the counts, the rule IDs that blocked and the time, and no file name or
message. No verification command reads them, so they change no verdict.

A task is the verify runs of one module against one base revision, up to the
first ADMITTED. The first-pass rate is the share of admitted tasks whose first
run was admitted, and the blocking findings are counted on a task's first run
only, so a finding that survives three repair runs is counted once.

  --days N       look back N days (default 30); zero counts every record
  --module PATH  count only the runs of one module path
  --json         one JSON document on stdout
  --clear        delete every run record and exit

Examples
  goharness stats
  goharness stats --days 0 --json
`,
		"contract": `usage: goharness help contract

A task contract is an optional goharness.task.yaml at the repository root, or
any file passed with --contract. It declares what a task may do and what done
means for it. It can narrow scope, name the tests that have to pass, and record
a permission; it can never lower the quality bar.

  goal: migrate the retry loop off the deprecated helper
  scope:
    - internal/verify/
    - internal/tool/exec.go
  acceptance:
    - internal/tool TestRetryStopsAtTheAttemptBound
  risks:
    - concurrency
    - hot-path
  allowApiBreak: false
  allowPolicyEdit: false
  budgets:
    BenchmarkFingerprint:
      maxTimeIncreasePercent: 5
      maxAllocIncreasePercent: 0

Every key is optional.

  goal             one sentence, recorded in the report
  scope            paths the change may touch: an exact file, a glob, or a
                   subtree written with a trailing slash or "...". A changed
                   file outside it is GH-SCOPE-001
  acceptance       tests that have to run and pass before the task is done,
                   each written as a package directory and a top-level test
                   name. One that fails, is skipped or does not exist leaves
                   requirements-compliance INCONCLUSIVE. An entry committed at
                   the base revision binds even if the working tree drops it
  risks            domains to activate even where detection would not:
                   concurrency, network, persistence, public-api, tests,
                   hot-path, dependency
  allowApiBreak    admit a removed or re-signed exported symbol
  allowPolicyEdit  admit a change to goharness.yaml
  budgets          per-benchmark limits for the base/head comparison

Grants count only when they were committed at the base revision, because a
change that writes its own permission is authorising itself. A grant that
appears only in the working tree is ignored, reported as GH-POLICY-003, and
listed under contract.ignoredGrants in the report.

Examples
  goharness verify --contract task.yaml --agent
`,
		"help": `usage: goharness help [command]

With no argument, prints the global usage: the command table, common flags,
the exit-code table, and the agent protocol. With a command, prints that
command's usage and examples. "goharness help contract" documents the task
contract file.

Examples
  goharness help
  goharness help verify
  goharness help contract
`,
		"version": "usage: goharness version\n\nPrints the harness version and every pinned component.\n\nExamples\n  goharness version\n",
	}
}

// knownCommands is the set nearest-match suggestion searches.
func knownCommands() []string {
	return []string{
		"verify", "audit", "fast", "setup", "tools", "fix",
		"explain", "diff", "doctor", "stats", "skill", "replay", "explore", "candidates", "help", "version",
	}
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n") + "\n"
}

// behaviourUsage holds the topics about behavioural verification: the commands
// that work with a recorded failure, and the file format of a requirement.
func behaviourUsage() map[string]string {
	return map[string]string{
		"replay":       replayUsage,
		"explore":      exploreUsage,
		"candidates":   candidatesUsage,
		"requirements": requirementsUsage,
	}
}

const replayUsage = `usage: goharness replay [--requirement ID] [--dir DIR] [--jobs N] REPORT

Runs the behavioural failures a report recorded again, on the current tree:
the same evaluator, from the same copy of its requirement bundle, with the same
generated input and the same bounds. It is the short loop of a repair, one
evaluator instead of a whole verification.

  PASSES       the evaluator now passes with the recorded input
  REPRODUCED   the recorded failure happened again
  UNAVAILABLE  the failure cannot be run as recorded, with the reason; a
               bundle whose bytes changed since is never replayed

REPORT is a goharness.report/v2 document, the file "verify --report" writes.
--requirement replays one failure by its requirement ID.

A replay answers for the recorded failures and nothing else. A repair that
passes it is finished only by "goharness verify --agent".

Exit codes
  0  no recorded failure fails any longer
  1  at least one recorded failure was reproduced
  2  a failure could not be replayed, or the report could not be read
`

const exploreUsage = `usage: goharness explore [--requirements DIR] [--budget B] [--workers N]
                         [--shard I/N] [--out FILE] [--corpus DIR] [--dir DIR]
       goharness explore --merge [--out FILE] [--corpus DIR] FILE...

Searches the fuzz requirements of a bundle for inputs they reject, on the
working tree, under a larger budget than a verification spends. The default is
20000 generated inputs per property from each of four seeds.

  --budget B     inputs per property and seed, as a count (50000x) or a
                 duration (10m); a count is spent on the same inputs every run
  --workers N    independent seeds per property
  --shard I/N    take part I of N of the search's jobs, each job being one
                 requirement from one seed, so N machines can each take a part
  --out FILE     write the goharness.exploration/v1 document
  --merge        fold the documents named as arguments into one; parts of
                 different bundles, revisions or budgets are refused
  --corpus DIR   write each counterexample below DIR, where its evaluator's
                 package looks for it; with DIR a bundle's root the inputs land
                 in the bundle and the next verification replays them

A search is an input to a decision, not one: nothing it writes is read by
"goharness verify" until a counterexample is put in a bundle. A search that
finds nothing has shown nothing beyond the inputs it ran.

Exit codes
  0  no counterexample
  1  an input breaks a requirement
  2  a requirement could not be searched, or the search could not run
`

const candidatesUsage = `usage: goharness candidates --base REV [--requirements DIR] [--depth D]
                            [--budget B] [--workers N] [--json] REV...

Judges several revisions against one copy of the protected requirements and
prints them side by side. Every candidate meets the same evaluators, built from
the same bytes, and is compared with the same base revision. Without
--requirements the bundle is the one the base revision commits.

It answers which of several attempts does what was required, and nothing
else: no lint, no tests of the repository's own, no comparison of findings.
The candidate that is chosen still has to pass "goharness verify".

Exit codes
  0  at least one candidate meets every requirement
  1  every candidate violates one
  2  none violates one and something could not be verified
`

const requirementsUsage = `Protected requirements

A requirement is a Go test or fuzz function with directives in its doc
comment. The function decides it; the comment is its statement.

    // Retry makes no further attempt once its context is cancelled.
    //
    //goharness:requirement RETRY-CANCEL
    //goharness:source https://example.invalid/issues/194
    //goharness:change fix
    func TestRetryStopsAfterCancel(t *testing.T) { ... }

  requirement ID   names it; required
  source TEXT      where it came from
  change KIND      fix: it must fail at the base revision and pass now
                   refactor: it must pass at both and log the same lines
                   feature: nothing is asked of the base revision
  subject DIR      a main package the evaluator drives as a built program; it
                   is then built on its own and reads HARNESS_SUBJECT and
                   HARNESS_BASELINE for the two builds
  budget B         inputs a fuzz evaluator asks for per seed
  domain a=0..5    the finite inputs a fuzz evaluator is run over in full
  timeout D        the bound on one run (default 1m)

Files mirror the module: retry/cancel_test.go judges the package in retry/.
Fixtures beside an evaluator travel with it, and it runs where they are.

Where a bundle lives decides what protects it:
  --requirements DIR            outside the tree: the change could not write it
  .goharness/requirements       the copy at the base revision judges the change
  --approve-requirements DIGEST the tree's copy binds, by its exact bytes

A change that rewrites or removes a committed requirement file is judged by
the file as it was, and the edit is GH-REQ-002. Adding one is not an edit.

Each requirement ends met, violated (GH-REQ-001, REJECTED) or unverifiable
(INCONCLUSIVE), with what the base revision showed: fixed, held, new,
regressed or unmet. docs/behaviour.md is the full description.
`
