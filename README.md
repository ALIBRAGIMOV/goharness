<p align="center">
  <img src="docs/assets/hero.jpg" alt="A gopher studies a glass cube of code through a loupe. goharness: a change gets in only when the evidence says so." width="100%">
</p>

<p align="center">
  <a href="https://github.com/ALIBRAGIMOV/goharness/actions/workflows/verify.yml"><img src="https://github.com/ALIBRAGIMOV/goharness/actions/workflows/verify.yml/badge.svg" alt="verify"></a>
  <a href="https://github.com/ALIBRAGIMOV/goharness/releases"><img src="https://img.shields.io/github/v/release/ALIBRAGIMOV/goharness?color=00ADD8" alt="release"></a>
  <a href="https://pkg.go.dev/github.com/ALIBRAGIMOV/goharness"><img src="https://pkg.go.dev/badge/github.com/ALIBRAGIMOV/goharness.svg" alt="Go reference"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-00ADD8" alt="MIT license"></a>
</p>

# goharness

**An admission gate for Go changes.** Green tests and a clean linter do not
mean a change is safe to merge. goharness asks one question, *is this change
admissible?*, and answers it with evidence. One binary, zero configuration,
the same answer every time.

```sh
go install github.com/ALIBRAGIMOV/goharness/cmd/goharness@latest

goharness setup     # once: pinned tools, offline vulnerability database, agent skill
goharness verify    # judge the change in your working tree
```

## Three verdicts, no score

<p align="center">
  <img src="docs/assets/verdicts.jpg" alt="Three stones on display: a cut emerald labelled ADMITTED, a cut ruby labelled REJECTED, and an uncut amber labelled INCONCLUSIVE" width="100%">
</p>

| Verdict | Exit | Meaning |
|---|---|---|
| `ADMITTED` | 0 | Every quality claim has evidence |
| `REJECTED` | 1 | A required rule failed, with the line and the fix |
| `INCONCLUSIVE` | 2 | Evidence could not be produced. Never a pass |

Two of the stones are cut: the evidence decided. The amber is not: something
could not be measured, and the gate says so instead of guessing.

## See it stop a change that passes its tests

![A change that passes its tests is rejected, then admitted after the repair](docs/demo/demo.gif)

The change drops an error and quietly weakens a test. Build, vet and tests
stay green. The gate rejects it, names both lines, and admits the repair.
Run it yourself: `sh docs/demo/demo.sh`.

## What it checks

```mermaid
flowchart LR
    C([your change]) --> G{{goharness verify}}
    G --> T["tests under the race detector<br/>mutation of the lines you wrote"]
    G --> S["strict lint and vet<br/>vulnerabilities, leaks, path analysis"]
    G --> B["against the base revision<br/>API, benchmarks, weakened tests"]
    T --> V[14 quality claims]
    S --> V
    B --> V
    V --> A([ADMITTED])
    V --> R([REJECTED])
    V --> I([INCONCLUSIVE])
```

- **The change is judged, not the repository.** Old debt is counted and
  named, never blamed on you.
- **Tests have to mean something.** A mutant of your lines must be noticed.
  A weakened test, a rewritten expectation and a suite that never ran are
  all reported.
- **A change cannot grade itself.** Protected requirements, policy and
  exceptions are read from the base revision.
- **Missing evidence is never a pass.** A tool that could not run is
  `INCONCLUSIVE`, with the command that fixes it.
- **Deterministic.** Pinned tools, offline, no LLM in the loop. Two runs
  over the same tree produce the same report.

## Does it catch more than CI?

Four known-defective changes to public Go repositories, scored by held-out
tests that no tool saw:

| Judge | Defective changes caught |
|---|---|
| The projects' own CI | 1 of 4 |
| goharness | 4 of 4 |

Four cases cannot carry a rate, and the gate also blocked one correct change
for a lint finding. [The whole table and the method](benchmark/README.md).

## For coding agents

One line in the agent's instruction file is enough:

```
Finish every task by running `goharness verify --agent` and resolving every FAIL
and INCONCLUSIVE claim until the verdict is ADMITTED.
```

`--agent` prints one JSON document: the verdict, every finding with the
command that fixes it, and what to do next. `goharness setup` installs the
skill for Claude Code and Codex. Details: [agent contract](docs/agent-contract.md).

## In CI

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }        # the gate needs the base revision
- uses: actions/setup-go@v5
  with: { go-version: '1.27' }
- run: go run github.com/ALIBRAGIMOV/goharness/cmd/goharness@latest setup --no-skill
- run: go run github.com/ALIBRAGIMOV/goharness/cmd/goharness@latest verify --base origin/main --no-cache
```

## Learn more

- **[Guide](docs/guide.md)**: the long read. Everything it runs, what a change cannot do to the gate, questions people ask.
- **[Philosophy](docs/philosophy.md)**: the bet and the principles the code holds to.
- **[Admission model](docs/admission-model.md)**: claims, obligations, the report, the CLI.
- **[Behaviour](docs/behaviour.md)**: protected requirements, replay, mutation, injected faults.
- **[Threat model](docs/threat-model.md)**: every route to an unearned `ADMITTED` and the test that closes it.
- **[Alongside golangci-lint](docs/adopting-alongside-golangci.md)**: adopting the gate in a repository that already lints.
- **[Releases](docs/releases/)**: what each release changed.

Requires Go 1.27 or later. [MIT](LICENSE).

<sub>The Go gopher was designed by <a href="https://go.dev/blog/gopher">Renée French</a>
and is licensed under <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>.
The illustrations above are generated artwork based on it.</sub>
