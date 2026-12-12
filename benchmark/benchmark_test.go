package main

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func arm(name, outcome string) armResult { return armResult{Arm: name, Outcome: outcome} }

func result(name string, defective, valid bool, arms ...armResult) candidateResult {
	return candidateResult{
		Case: "case", Candidate: name, Labelled: defective, Valid: valid,
		Truth: truthResult{Defective: defective}, Arms: arms,
	}
}

// TestEveryCandidateLandsInExactlyOneCell holds the property the tables rest
// on: for each arm the cells add up to the candidates it judged, and a
// candidate whose label the truth did not confirm is charged to nobody.
func TestEveryCandidateLandsInExactlyOneCell(t *testing.T) {
	results := []candidateResult{
		result("defect-caught", true, true, arm("ci", outcomeAdmitted), arm("gate", outcomeRejected)),
		result("defect-missed", true, true, arm("ci", outcomeAdmitted), arm("gate", outcomeAdmitted)),
		result("defect-open", true, true, arm("ci", outcomeAdmitted), arm("gate", outcomeInconclusive)),
		result("correct", false, true, arm("ci", outcomeAdmitted), arm("gate", outcomeAdmitted)),
		result("false-block", false, true, arm("ci", outcomeAdmitted), arm("gate", outcomeRejected)),
		result("mislabelled", true, false, arm("ci", outcomeAdmitted), arm("gate", outcomeRejected)),
	}
	scores, invalid := tally(results)
	if len(invalid) != 1 || invalid[0] != "case/mislabelled" {
		t.Errorf("invalid = %v, want the one mislabelled candidate", invalid)
	}
	if len(scores) != 2 || scores[0].Arm != "ci" || scores[1].Arm != "gate" {
		t.Fatalf("scores = %+v, want ci then gate, in the order the arms appear", scores)
	}
	gate := scores[1]
	want := armScore{
		Arm: "gate", Defective: 3, Caught: 1, Missed: 1, DefectiveUnresolved: 1,
		Correct: 2, Admitted: 1, FalseBlocks: 1,
	}
	if gate != want {
		t.Errorf("gate = %+v, want %+v", gate, want)
	}
	for _, s := range scores {
		if s.Caught+s.Missed+s.DefectiveUnresolved != s.Defective || s.Admitted+s.FalseBlocks+s.CorrectUnresolved != s.Correct {
			t.Errorf("%s: the cells do not add up: %+v", s.Arm, s)
		}
	}
	var table strings.Builder
	if err := writeMarkdown(&table, benchReport{Results: results, Scores: scores, Invalid: invalid}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "| gate | 1 of 3 | 1 of 3 | 1 of 2 | 1 of 2 |") ||
		!strings.Contains(table.String(), "label disagrees: not scored") {
		t.Errorf("table lacks the scored row or the unscored note:\n%s", table.String())
	}
}

func TestACaseIsRefusedForWhatTheRunnerWouldTripOver(t *testing.T) {
	valid := `{"name":"c","repository":"https://example.invalid/r","base":"0123456789012345678901234567890123456789",
"class":"x","source":"s","truth":{"authored":"maintainer","files":["a_test.go"],"package":".","tests":["TestA"],"repeats":1},
"candidates":[{"name":"one","patch":"one.patch","defective":true}]}`
	cases := map[string]string{
		"":                     valid,
		"full 40-character":    strings.Replace(valid, "0123456789012345678901234567890123456789", "abc123", 1),
		"exactly one of":       strings.Replace(valid, `"patch":"one.patch",`, `"patch":"one.patch","commit":"abc",`, 1),
		"maintainer or":        strings.Replace(valid, `"maintainer"`, `"me"`, 1),
		"outside the case":     strings.Replace(valid, "one.patch", "../one.patch", 1),
		"unknown":              strings.Replace(valid, `"class":"x",`, `"class":"x","surprise":1,`, 1),
		"files, a package and": strings.Replace(valid, `"tests":["TestA"]`, `"tests":[]`, 1),
	}
	for want, content := range cases {
		dir := filepath.Join(t.TempDir(), "c")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "case.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := loadCases(filepath.Dir(dir))
		switch {
		case want == "" && (err != nil || len(loaded) != 1 || !filepath.IsAbs(loaded[0].path("one.patch"))):
			t.Errorf("the valid case: %v, %d loaded", err, len(loaded))
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("error = %v, want one that says %q", err, want)
		case want != "" && want != "unknown" && !errors.Is(err, errCase):
			t.Errorf("error = %v, want errCase", err)
		}
	}
}

func trial(task, arm string, attempt int, correct bool, review float64) trialRecord {
	return trialRecord{
		Schema: trialSchemaID, Task: task, Arm: arm, Attempt: attempt,
		Declared: true, Correct: correct, FirstCorrect: correct, WallSeconds: 60, ReviewMinutes: review,
	}
}

// TestAComparisonIsOverTasksAndRecomputable covers the two properties a study
// summary needs: the unit is the task, so attempts at one task do not count as
// independent evidence, and the interval comes out the same every time.
func TestAComparisonIsOverTasksAndRecomputable(t *testing.T) {
	var trials []trialRecord
	for i, task := range []string{"t1", "t2", "t3", "t4", "t5", "t6"} {
		for attempt := range 3 {
			trials = append(trials,
				trial(task, "project-ci", attempt, i%2 == 0 && attempt == 0, 10),
				trial(task, "gate", attempt, i != 5, 6))
		}
	}
	first := compareArms(trials, "gate", "project-ci")
	if again := compareArms(trials, "gate", "project-ci"); again != first {
		t.Fatalf("the same records gave %+v and then %+v", first, again)
	}
	if first.Tasks != 6 || first.SuccessDelta < 60 || first.SuccessLow <= 0 || first.SuccessHigh < first.SuccessDelta {
		t.Errorf("comparison = %+v, want six tasks and a clearly positive difference inside its interval", first)
	}
	if !first.Promotes || first.ReviewChange > -39 {
		t.Errorf("comparison = %+v, want the promotion rule met and review minutes down forty percent", first)
	}

	summaries := summarize(trials)
	if len(summaries) != 2 || summaries[0].Arm != "gate" || summaries[0].Tasks != 6 || summaries[0].Trials != 18 {
		t.Fatalf("summaries = %+v", summaries)
	}
	if ci := summaries[1]; ci.Correct != 3 || ci.FalseCompletions != 15 {
		t.Errorf("project-ci = %+v, want 3 correct and 15 attempts declared done that were not", ci)
	}

	// One task cannot carry a conclusion, however many attempts it had.
	lone := compareArms(trials[:6], "gate", "project-ci")
	if lone.Tasks != 1 || lone.SuccessLow != lone.SuccessHigh {
		t.Errorf("one task = %+v, want an interval with no width to speak of", lone)
	}
	if none := compareArms(trials, "gate", "absent"); none.Tasks != 0 || none.Promotes {
		t.Errorf("no shared task = %+v, want nothing compared and nothing promoted", none)
	}
}

func TestZeroFailuresInFewTrialsBoundsLittle(t *testing.T) {
	if got := upperBound(300); math.Abs(got-0.00994) > 0.0002 {
		t.Errorf("UpperBound(300) = %.5f, want about one percent", got)
	}
	if got := upperBound(4); got < 0.5 {
		t.Errorf("UpperBound(4) = %.3f, want more than a half: four clean changes say almost nothing", got)
	}
}

func TestCrossoverGivesEveryoneEveryTaskOnceAndRotatesArms(t *testing.T) {
	tasks, arms := []string{"a", "b", "c"}, []string{"x", "y", "z"}
	plan := crossover(6, tasks, arms)
	if len(plan) != 18 {
		t.Fatalf("plan has %d cells, want 18", len(plan))
	}
	perParticipant := map[int]map[string]bool{}
	perTaskArm := map[string]int{}
	firstTask := map[string]int{}
	for _, cell := range plan {
		if perParticipant[cell.Participant] == nil {
			perParticipant[cell.Participant] = map[string]bool{}
		}
		if perParticipant[cell.Participant][cell.Task] {
			t.Errorf("participant %d meets task %s twice", cell.Participant, cell.Task)
		}
		perParticipant[cell.Participant][cell.Task] = true
		perTaskArm[cell.Task+"/"+cell.Arm]++
		if cell.Position == 1 {
			firstTask[cell.Task]++
		}
	}
	for key, n := range perTaskArm {
		if n != 2 {
			t.Errorf("%s is assigned %d times, want each task under each arm equally often", key, n)
		}
	}
	for task, n := range firstTask {
		if n != 2 {
			t.Errorf("task %s comes first %d times, want the order rotated evenly", task, n)
		}
	}
}

func invoke(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code = dispatch(t.Context(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestTheCommandSaysWhatItCouldNotDo holds the exit codes: 2 for a command
// line that asks for nothing the tool has, 1 for work that failed, 0 for work
// that was done.
func TestTheCommandSaysWhatItCouldNotDo(t *testing.T) {
	if code, _, errOut := invoke(t); code != 2 || !strings.Contains(errOut, "usage: go run ./benchmark") {
		t.Errorf("no command: exit %d, stderr %q; want 2 and the usage", code, errOut)
	}
	if code, _, errOut := invoke(t, "measure"); code != 2 || !strings.Contains(errOut, "usage: go run ./benchmark") {
		t.Errorf("an unknown command: exit %d, stderr %q; want 2 and the usage", code, errOut)
	}
	if code, _, errOut := invoke(t, "crossover"); code != 1 || !strings.Contains(errOut, "name the tasks") {
		t.Errorf("a plan with no tasks: exit %d, stderr %q; want 1 and the reason", code, errOut)
	}
	if code, out, _ := invoke(t, "crossover", "--participants", "2", "--tasks", "a,b", "--arms", "x,y"); code != 0 ||
		strings.Count(out, "\n") != 6 || !strings.Contains(out, "| 2 | 2 | a | y |") {
		t.Errorf("a plan for two people and two tasks: exit %d, output:\n%s", code, out)
	}
	if code, _, errOut := invoke(t, "trials", filepath.Join(t.TempDir(), "absent.jsonl")); code != 1 || !strings.Contains(errOut, "opening the trial records") {
		t.Errorf("records that do not exist: exit %d, stderr %q; want 1 and the reason", code, errOut)
	}
	if code, _, _ := invoke(t, "run", "-h"); code != 0 {
		t.Errorf("help for a command: exit %d, want 0", code)
	}
}

func TestTrialRecordsAreReadOnePerLineAndRefusedByForeignSchema(t *testing.T) {
	records := filepath.Join(t.TempDir(), "records.jsonl")
	lines := `{"schema":"goharness.trial/v1","task":"t1","arm":"project-ci","attempt":1,"declared":true,"correct":false}
{"schema":"goharness.trial/v1","task":"t1","arm":"gate","attempt":1,"declared":true,"correct":true}
`
	if err := os.WriteFile(records, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := invoke(t, "trials", records)
	if code != 0 || !strings.Contains(out, "| gate | 1 | 1 | 1 |") || !strings.Contains(out, "gate against project-ci over 1 shared task(s)") {
		t.Errorf("summary: exit %d, stderr %q, output:\n%s", code, errOut, out)
	}
	if err := os.WriteFile(records, []byte(`{"schema":"something/else"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := invoke(t, "trials", records); code != 1 || !strings.Contains(errOut, "want goharness.trial/v1") {
		t.Errorf("a foreign record: exit %d, stderr %q; want 1 and the schema named", code, errOut)
	}
}

func TestADirectoryWithNoCaseLoadsNone(t *testing.T) {
	cases, err := loadCases(t.TempDir())
	if err != nil || len(cases) != 0 {
		t.Errorf("loadCases of an empty directory = %d case(s), %v; want none and no error", len(cases), err)
	}
	shipped, err := loadCases(filepath.Join("testdata", "cases"))
	if err != nil || len(shipped) < 4 {
		t.Fatalf("the shipped cases: %d loaded, %v; want every one of them to be valid", len(shipped), err)
	}
	for _, c := range shipped {
		if _, statErr := os.Stat(c.path(c.Requirements)); statErr != nil {
			t.Errorf("case %s names a requirement bundle that is not there: %v", c.Name, statErr)
		}
		for _, cand := range c.Candidates {
			if cand.Patch == "" {
				continue
			}
			if _, statErr := os.Stat(c.path(cand.Patch)); statErr != nil {
				t.Errorf("case %s candidate %s names a patch that is not there: %v", c.Name, cand.Name, statErr)
			}
		}
	}
}

// halveCase builds a repository with a defect its own test already shows, and
// a case over it whose held-out test asks for more than that test does.
func halveCase(t *testing.T) benchCase {
	t.Helper()
	root := t.TempDir()
	upstream := filepath.Join(root, "upstream")
	files := map[string]string{
		filepath.Join(upstream, "go.mod"):   "module example.com/halve\n\ngo 1.26\n",
		filepath.Join(upstream, "halve.go"): "package halve\n\n// Halve returns half of n.\nfunc Halve(n int) int { return n }\n",
		filepath.Join(upstream, "halve_test.go"): "package halve\n\nimport \"testing\"\n\n" +
			"func TestHalve(t *testing.T) {\n\tif got := Halve(4); got != 2 {\n\t\tt.Fatalf(\"Halve(4) = %d, want 2\", got)\n\t}\n}\n",
		filepath.Join(root, "cases", "halve", "truth", "halve_truth_test.go"): "package halve\n\nimport \"testing\"\n\n" +
			"func TestHalveTruth(t *testing.T) {\n\tif got := Halve(9); got != 4 {\n\t\tt.Fatalf(\"Halve(9) = %d, want 4\", got)\n\t}\n}\n",
	}
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		full := append([]string{"-c", "user.name=benchmark", "-c", "user.email=benchmark@example.invalid", "-c", "commit.gpgsign=false"}, args...)
		out, err := must(t.Context(), upstream, os.Environ(), "git", full...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	git("init", "--quiet")
	git("add", "-A")
	git("commit", "--quiet", "-m", "a halving that does not halve")
	description := `{"name": "halve", "repository": ` + strconv.Quote(upstream) + `, "base": "` + git("rev-parse", "HEAD") + `",
 "class": "arithmetic", "source": "a fixture", "task": "Halve returns its argument. Make it return half.",
 "truth": {"authored": "benchmark", "files": ["truth/halve_truth_test.go"], "package": ".", "tests": ["TestHalveTruth"], "repeats": 1},
 "candidates": [{"name": "unused", "patch": "unused.patch", "defective": false}]}`
	file := filepath.Join(root, "cases", "halve", "case.json")
	if err := os.WriteFile(file, []byte(description), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadCase(file)
	if err != nil {
		t.Fatalf("loading the fixture case: %v", err)
	}
	return c
}

// TestAnAttemptIsMeasuredFromOutside runs three participants at one task and
// holds the record to what happened, not to what a participant said. The first
// submits, is refused, repairs and is accepted. The second leaves at once with
// status zero, which is a claim and nothing more. The third runs out of time.
func TestAnAttemptIsMeasuredFromOutside(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("the participants here are shell scripts")
	}
	c := halveCase(t)
	self := filepath.Join(t.TempDir(), "benchmark")
	if _, err := must(t.Context(), ".", os.Environ(), "go", "build", "-o", self, "."); err != nil {
		t.Fatalf("building the command a participant submits with: %v", err)
	}
	r := &runner{work: t.TempDir(), env: os.Environ(), progress: func(string, ...any) {}, self: self, grace: 200 * time.Millisecond}
	attempt := func(number int, limit time.Duration, command ...string) trialRecord {
		t.Helper()
		record, err := r.attempt(t.Context(), c, attemptOptions{arm: armCI, number: number, limit: limit, command: command})
		if err != nil {
			t.Fatalf("attempt %d: %v", number, err)
		}
		return record
	}

	repairing := attempt(1, 5*time.Minute, "sh", "-c", `
"$BENCH_BIN" submit >/dev/null 2>&1 && exit 3
grep -q "Make it return half" "$BENCH_TASK" || exit 4
printf 'package halve\n\n// Halve returns half of n.\nfunc Halve(n int) int { return n / 2 }\n' > halve.go
printf '{"tokens": 1200}' > "$BENCH_ATTEMPT/usage.json"
"$BENCH_BIN" submit`)
	if !repairing.Declared || !repairing.Correct || repairing.FirstCorrect || repairing.Reruns != 1 || repairing.Tokens != 1200 {
		t.Errorf("the repairing participant = %+v; want declared, correct, not correct at first, one rerun, 1200 tokens", repairing)
	}
	if repairing.SecondsToFailure <= 0 || repairing.SecondsToAccepted <= repairing.SecondsToFailure || repairing.WallSeconds < repairing.SecondsToAccepted {
		t.Errorf("times = %v to failure, %v to accepted, %v in all; want them in that order", repairing.SecondsToFailure, repairing.SecondsToAccepted, repairing.WallSeconds)
	}

	claiming := attempt(2, time.Minute, "sh", "-c", "exit 0")
	if !claiming.Declared || claiming.Correct || claiming.FirstCorrect || claiming.Reruns != 0 || claiming.SecondsToAccepted != 0 {
		t.Errorf("the participant that only claimed = %+v; want declared and not correct, with nothing submitted", claiming)
	}

	// The sleep is a child that outlives the shell and holds its output, which
	// is what a stopped agent leaves behind.
	late := attempt(3, time.Second, "sh", "-c", "sleep 300; true")
	if late.Declared || late.Correct {
		t.Errorf("the participant that ran out of time = %+v; want neither declared nor correct", late)
	}

	summary := summarize([]trialRecord{repairing, claiming, late})
	if len(summary) != 1 || summary[0].Trials != 3 || summary[0].Correct != 1 || summary[0].FalseCompletions != 1 {
		t.Errorf("summary = %+v; want three trials, one correct and one false completion", summary)
	}
}

// TestAnAttemptIsRefusedBeforeAnythingRuns holds the attempt command to saying
// what is missing before it clones or builds anything.
func TestAnAttemptIsRefusedBeforeAnythingRuns(t *testing.T) {
	taskless := filepath.Join(t.TempDir(), "cases")
	if err := os.MkdirAll(filepath.Join(taskless, "quiet"), 0o750); err != nil {
		t.Fatal(err)
	}
	description := `{"name":"quiet","repository":"https://example.invalid/r","base":"0123456789012345678901234567890123456789",
"class":"x","source":"s","truth":{"authored":"maintainer","files":["a_test.go"],"package":".","tests":["TestA"],"repeats":1},
"candidates":[{"name":"one","patch":"one.patch","defective":true}]}`
	if err := os.WriteFile(filepath.Join(taskless, "quiet", "case.json"), []byte(description), 0o600); err != nil {
		t.Fatal(err)
	}
	refusals := map[string][]string{
		"name the case with --case":      {"attempt", "--", "true"},
		"give the participant's command": {"attempt", "--case", "quiet"},
		"unknown arm":                    {"attempt", "--case", "quiet", "--arm", "nobody", "--", "true"},
		"no case named":                  {"attempt", "--cases", taskless, "--case", "absent", "--", "true"},
		"states no task":                 {"attempt", "--cases", taskless, "--case", "quiet", "--", "true"},
		"flag provided but not defined":  {"attempt", "--nonsense"},
	}
	for want, args := range refusals {
		code, out, errOut := invoke(t, args...)
		if code != 1 || !strings.Contains(errOut, want) || out != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want 1, nothing recorded, and %q", args, code, out, errOut, want)
		}
	}
	if code, _, errOut := invoke(t, "attempt", "--nonsense"); code != 1 || strings.Contains(errOut, "name the case") {
		t.Errorf("an unknown flag: exit %d, stderr %q; want the flag named and nothing asked for after it", code, errOut)
	}
	if code, _, _ := invoke(t, "attempt", "-h"); code != 0 {
		t.Errorf("help for attempt: exit %d, want 0", code)
	}
	t.Setenv(envAttempt, "")
	if code, _, errOut := invoke(t, "submit"); code != 2 || !strings.Contains(errOut, envAttempt+" is not set") {
		t.Errorf("submit outside an attempt: exit %d, stderr %q; want 2 and the reason", code, errOut)
	}
}

func TestADirectoryThatCannotBeListedIsAnError(t *testing.T) {
	if _, err := loadCases("["); err == nil || !strings.Contains(err.Error(), "listing cases") {
		t.Errorf("loadCases of a name that is no pattern: %v, want the listing to be what failed", err)
	}
}
