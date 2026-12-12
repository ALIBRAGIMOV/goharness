package main

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
)

// trialSchemaID identifies one record of an agent trial or a human study.
const trialSchemaID = "goharness.trial/v1"

// trialRecord is one attempt at one task under one arm, by an agent or a person.
//
// The record holds outcomes and costs and nothing that identifies a person: a
// participant is a label the study assigns. What makes an attempt correct is
// the task's hidden suite, never the participant's own report that it is done.
type trialRecord struct {
	Schema      string `json:"schema"`
	Task        string `json:"task"`
	Arm         string `json:"arm"`
	Attempt     int    `json:"attempt"`
	Participant string `json:"participant,omitempty"`
	// Declared says the participant called the task finished. Correct says the
	// hidden suite agreed. Declared without correct is a false completion.
	Declared bool `json:"declared"`
	Correct  bool `json:"correct"`
	// FirstCorrect says the first tree the participant submitted to its gate
	// already passed the hidden suite.
	FirstCorrect bool `json:"firstCorrect"`
	// Reruns counts gate runs after the first.
	Reruns int `json:"reruns"`
	// SecondsToFailure is the time to the first actionable failure, and
	// SecondsToAccepted the time to the first accepted tree; zero when there
	// was none.
	SecondsToFailure  float64 `json:"secondsToFailure"`
	SecondsToAccepted float64 `json:"secondsToAccepted"`
	WallSeconds       float64 `json:"wallSeconds"`
	// ActiveMinutes and ReviewMinutes are human attention, measured apart from
	// waiting. They are zero for an agent.
	ActiveMinutes float64 `json:"activeMinutes"`
	ReviewMinutes float64 `json:"reviewMinutes"`
	Tokens        int64   `json:"tokens"`
}

// armSummary is what one arm's trials add up to.
type armSummary struct {
	Arm              string  `json:"arm"`
	Trials           int     `json:"trials"`
	Tasks            int     `json:"tasks"`
	Correct          int     `json:"correct"`
	FirstCorrect     int     `json:"firstCorrect"`
	FalseCompletions int     `json:"falseCompletions"`
	MedianWall       float64 `json:"medianWallSeconds"`
	P90Wall          float64 `json:"p90WallSeconds"`
	MedianActive     float64 `json:"medianActiveMinutes"`
	MedianReview     float64 `json:"medianReviewMinutes"`
	MedianTokens     float64 `json:"medianTokens"`
	MedianReruns     float64 `json:"medianReruns"`
}

// comparison is one arm against a control over the tasks both attempted.
type comparison struct {
	Arm     string `json:"arm"`
	Control string `json:"control"`
	Tasks   int    `json:"tasks"`
	// SuccessDelta is the mean over tasks of the difference in the share of
	// correct attempts, in percentage points, with a 95% interval from
	// resampling tasks. Tasks are the unit because attempts at one task are
	// not independent of each other.
	SuccessDelta float64 `json:"successDeltaPoints"`
	SuccessLow   float64 `json:"successLowPoints"`
	SuccessHigh  float64 `json:"successHighPoints"`
	// ReviewChange is the relative change in median review minutes, in
	// percent; zero when neither arm recorded any.
	ReviewChange float64 `json:"reviewChangePercent"`
	// Promotes applies the pilot rule: at least fifteen points more success
	// with the whole interval above zero, or at least a fifth fewer review
	// minutes with success not lower.
	Promotes bool   `json:"promotes"`
	Reason   string `json:"reason"`
}

// The pilot's promotion thresholds.
const (
	promoteSuccessPoints = 15.0
	promoteReviewPercent = -20.0
	bootstrapResamples   = 4000
	bootstrapSeed        = 20261211
)

// summarize groups trials by arm, in arm name order.
func summarize(trials []trialRecord) []armSummary {
	byArm := map[string][]trialRecord{}
	for _, t := range trials {
		byArm[t.Arm] = append(byArm[t.Arm], t)
	}
	out := make([]armSummary, 0, len(byArm))
	for _, arm := range slices.Sorted(maps.Keys(byArm)) {
		group := byArm[arm]
		s := armSummary{Arm: arm, Trials: len(group)}
		tasks := map[string]bool{}
		var wall, active, review, tokens, reruns []float64
		for _, t := range group {
			tasks[t.Task] = true
			if t.Correct {
				s.Correct++
			}
			if t.FirstCorrect {
				s.FirstCorrect++
			}
			if t.Declared && !t.Correct {
				s.FalseCompletions++
			}
			wall = append(wall, t.WallSeconds)
			active = append(active, t.ActiveMinutes)
			review = append(review, t.ReviewMinutes)
			tokens = append(tokens, float64(t.Tokens))
			reruns = append(reruns, float64(t.Reruns))
		}
		s.Tasks = len(tasks)
		s.MedianWall, s.P90Wall = quantile(wall, 0.5), quantile(wall, 0.9)
		s.MedianActive, s.MedianReview = quantile(active, 0.5), quantile(review, 0.5)
		s.MedianTokens, s.MedianReruns = quantile(tokens, 0.5), quantile(reruns, 0.5)
		out = append(out, s)
	}
	return out
}

// quantile is the nearest-rank quantile of a sample, zero for an empty one.
func quantile(values []float64, q float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(values))
	rank := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[min(max(rank, 0), len(sorted)-1)]
}

// compareArms measures one arm against a control over the tasks both attempted.
func compareArms(trials []trialRecord, arm, control string) comparison {
	out := comparison{Arm: arm, Control: control}
	rates := func(name string) map[string]float64 {
		correct, total := map[string]float64{}, map[string]float64{}
		for _, t := range trials {
			if t.Arm != name {
				continue
			}
			total[t.Task]++
			if t.Correct {
				correct[t.Task]++
			}
		}
		for task := range total {
			correct[task] /= total[task]
		}
		return correct
	}
	treated, baseline := rates(arm), rates(control)
	var deltas []float64
	for _, task := range slices.Sorted(maps.Keys(treated)) {
		if base, both := baseline[task]; both {
			deltas = append(deltas, 100*(treated[task]-base))
		}
	}
	out.Tasks = len(deltas)
	if len(deltas) == 0 {
		out.Reason = "the two arms share no task, so there is nothing to compare"
		return out
	}
	out.SuccessDelta = mean(deltas)
	out.SuccessLow, out.SuccessHigh = bootstrap(deltas)
	out.ReviewChange = reviewChange(trials, arm, control)
	switch {
	case out.SuccessDelta >= promoteSuccessPoints && out.SuccessLow > 0:
		out.Promotes = true
		out.Reason = fmt.Sprintf("success is %.1f points higher and the interval stays above zero", out.SuccessDelta)
	case out.ReviewChange <= promoteReviewPercent && out.SuccessLow >= 0:
		out.Promotes = true
		out.Reason = fmt.Sprintf("review minutes are %.0f%% lower and success is not lower", -out.ReviewChange)
	default:
		out.Reason = "neither threshold is met with the interval this many tasks allow"
	}
	return out
}

func mean(values []float64) float64 {
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// bootstrap resamples per-task differences and returns the 2.5th and 97.5th
// percentiles of their mean. The sequence it draws from starts at a constant,
// so the same records always give the same interval.
func bootstrap(deltas []float64) (low, high float64) {
	draw := sequence(bootstrapSeed + len(deltas))
	means := make([]float64, 0, bootstrapResamples)
	for range bootstrapResamples {
		sum := 0.0
		for range deltas {
			sum += deltas[draw.below(len(deltas))]
		}
		means = append(means, sum/float64(len(deltas)))
	}
	return quantile(means, 0.025), quantile(means, 0.975)
}

// sequence is a small reproducible generator for resampling: a linear
// congruential step kept inside the non-negative range of int. Nothing here is
// a secret, and the property that matters is that a report can be recomputed
// bit for bit.
type sequence int

const sequenceMask = 1<<62 - 1

func (s *sequence) below(n int) int {
	next := (int(*s)*6364136223846793005 + 1442695040888963407) & sequenceMask
	*s = sequence(next)
	return (next >> 16) % n
}

func reviewChange(trials []trialRecord, arm, control string) float64 {
	minutes := func(name string) []float64 {
		var out []float64
		for _, t := range trials {
			if t.Arm == name && t.ReviewMinutes > 0 {
				out = append(out, t.ReviewMinutes)
			}
		}
		return out
	}
	treated, baseline := quantile(minutes(arm), 0.5), quantile(minutes(control), 0.5)
	if baseline == 0 {
		return 0
	}
	return 100 * (treated - baseline) / baseline
}

// upperBound is the one-sided 95% upper bound on a rate that was observed zero
// times in n independent trials. It is what "no false block in n changes" is
// worth, and for a small n that is very little.
func upperBound(n int) float64 {
	if n <= 0 {
		return 1
	}
	return 1 - math.Pow(0.05, 1/float64(n))
}

// assignment is one cell of a crossover plan.
type assignment struct {
	Participant int    `json:"participant"`
	Position    int    `json:"position"`
	Task        string `json:"task"`
	Arm         string `json:"arm"`
}

// crossover lays out a counterbalanced study: every participant does every
// task once, the arm a task is done under rotates across participants, and so
// does the order of tasks. No participant meets a task twice, which is what
// keeps a remembered solution out of the comparison.
func crossover(participants int, tasks, arms []string) []assignment {
	var plan []assignment
	for p := range participants {
		for position := range tasks {
			task := (position + p) % len(tasks)
			plan = append(plan, assignment{
				Participant: p + 1, Position: position + 1,
				Task: tasks[task], Arm: arms[(task+p)%len(arms)],
			})
		}
	}
	return plan
}

// writeTrialSummary renders arm summaries and comparisons against a control.
func writeTrialSummary(w io.Writer, trials []trialRecord, control string) error {
	var b strings.Builder
	summaries := summarize(trials)
	b.WriteString("| arm | trials | tasks | correct | first submission correct | false completions | median wall | p90 wall | median review min | median tokens |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range summaries {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %.0fs | %.0fs | %.1f | %.0f |\n",
			s.Arm, s.Trials, s.Tasks, s.Correct, s.FirstCorrect, s.FalseCompletions,
			s.MedianWall, s.P90Wall, s.MedianReview, s.MedianTokens)
	}
	for _, s := range summaries {
		if s.Arm == control {
			continue
		}
		c := compareArms(trials, s.Arm, control)
		verdict := "does not meet the promotion rule"
		if c.Promotes {
			verdict = "meets the promotion rule"
		}
		fmt.Fprintf(&b, "\n%s against %s over %d shared task(s): success %+.1f points (95%% interval %+.1f to %+.1f), review minutes %+.0f%%; %s: %s\n",
			c.Arm, c.Control, c.Tasks, c.SuccessDelta, c.SuccessLow, c.SuccessHigh, c.ReviewChange, verdict, c.Reason)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("writing the trial summary: %w", err)
	}
	return nil
}

// sortTrials puts records in a fixed order, so a summary does not depend on
// the order attempts happened to finish in.
func sortTrials(trials []trialRecord) {
	slices.SortFunc(trials, func(a, b trialRecord) int {
		return cmp.Or(strings.Compare(a.Task, b.Task), strings.Compare(a.Arm, b.Arm), cmp.Compare(a.Attempt, b.Attempt))
	})
}
