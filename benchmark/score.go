package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// schemaID identifies the benchmark's result document.
const schemaID = "goharness.benchmark/v1"

// armScore is how one arm did over the candidates whose labels the truth
// confirmed. Every candidate lands in exactly one of six cells, so the counts
// add up and no rate is reported without its denominator.
type armScore struct {
	Arm string `json:"arm"`
	// Defective candidates: rejected, admitted, or left without a verdict.
	Defective           int `json:"defective"`
	Caught              int `json:"caught"`
	Missed              int `json:"missed"`
	DefectiveUnresolved int `json:"defectiveUnresolved"`
	// Correct candidates: admitted, rejected, or left without a verdict.
	Correct           int `json:"correct"`
	Admitted          int `json:"admitted"`
	FalseBlocks       int `json:"falseBlocks"`
	CorrectUnresolved int `json:"correctUnresolved"`
	// Failures and Reproduced count behavioural failure records and how many
	// the arm's own replay showed again.
	Failures   int   `json:"failures"`
	Reproduced int   `json:"reproduced"`
	WallMs     int64 `json:"wallMs"`
	CPUMs      int64 `json:"cpuMs"`
}

// benchReport is the benchmark's result document.
type benchReport struct {
	Schema string `json:"schema"`
	// Gates names the two builds of goharness that were compared.
	Gates   map[string]string `json:"gates"`
	Go      string            `json:"go"`
	Results []candidateResult `json:"results"`
	Scores  []armScore        `json:"scores"`
	// Invalid names the candidates whose label the held-out tests did not
	// confirm. They are listed, never scored: a wrong label is a defect in the
	// benchmark and would otherwise be charged to a gate.
	Invalid []string `json:"invalid"`
}

// tally scores every arm over the valid candidates, in the order the arms
// first appear.
func tally(results []candidateResult) (scores []armScore, invalid []string) {
	index := map[string]int{}
	invalid = []string{}
	for _, result := range results {
		if !result.Valid {
			invalid = append(invalid, result.Case+"/"+result.Candidate)
			continue
		}
		for _, arm := range result.Arms {
			i, known := index[arm.Arm]
			if !known {
				i = len(scores)
				index[arm.Arm] = i
				scores = append(scores, armScore{Arm: arm.Arm})
			}
			count(&scores[i], result.Truth.Defective, arm)
		}
	}
	return scores, invalid
}

func count(score *armScore, defective bool, arm armResult) {
	score.WallMs += arm.WallMs
	score.CPUMs += arm.CPUMs
	score.Failures += arm.Failures
	score.Reproduced += arm.Reproduced
	if defective {
		score.Defective++
		switch arm.Outcome {
		case outcomeRejected:
			score.Caught++
		case outcomeAdmitted:
			score.Missed++
		default:
			score.DefectiveUnresolved++
		}
		return
	}
	score.Correct++
	switch arm.Outcome {
	case outcomeAdmitted:
		score.Admitted++
	case outcomeRejected:
		score.FalseBlocks++
	default:
		score.CorrectUnresolved++
	}
}

// writeMarkdown renders the result as two tables: what each arm concluded
// about each candidate, and the scores with their denominators.
func writeMarkdown(w io.Writer, report benchReport) error {
	var b strings.Builder
	arms := make([]string, 0, len(report.Scores))
	for _, score := range report.Scores {
		arms = append(arms, score.Arm)
	}
	fmt.Fprintf(&b, "| case | candidate | held-out truth | %s |\n", strings.Join(arms, " | "))
	fmt.Fprintf(&b, "|---|---|---|%s\n", strings.Repeat("---|", len(arms)))
	for _, result := range report.Results {
		truth := "correct"
		if result.Truth.Defective {
			truth = "defective"
		}
		if !result.Valid {
			truth += " (label disagrees: not scored)"
		}
		cells := make([]string, 0, len(arms))
		for _, name := range arms {
			cells = append(cells, cell(result, name))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", result.Case, result.Candidate, truth, strings.Join(cells, " | "))
	}
	b.WriteString("\n| arm | defective caught | defective missed | correct admitted | false blocks | no verdict | failures replayed | wall | cpu |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range report.Scores {
		fmt.Fprintf(&b, "| %s | %d of %d | %d of %d | %d of %d | %d of %d | %d | %d of %d | %.1fs | %.1fs |\n",
			s.Arm, s.Caught, s.Defective, s.Missed, s.Defective, s.Admitted, s.Correct, s.FalseBlocks, s.Correct,
			s.DefectiveUnresolved+s.CorrectUnresolved, s.Reproduced, s.Failures,
			float64(s.WallMs)/1000, float64(s.CPUMs)/1000)
	}
	b.WriteString("\nWhat the counts can carry: a rate observed zero times in n candidates is bounded, one-sided at 95%, only below 1 - 0.05^(1/n).\n")
	for _, s := range report.Scores {
		fmt.Fprintf(&b, "- %s: %d false block(s) in %d correct candidate(s)", s.Arm, s.FalseBlocks, s.Correct)
		if s.FalseBlocks == 0 && s.Correct > 0 {
			fmt.Fprintf(&b, ", so its false-block rate is below %.0f%%", 100*upperBound(s.Correct))
		}
		fmt.Fprintf(&b, "; %d miss(es) in %d defective candidate(s)", s.Missed, s.Defective)
		if s.Missed == 0 && s.Defective > 0 {
			fmt.Fprintf(&b, ", so its miss rate is below %.0f%%", 100*upperBound(s.Defective))
		}
		b.WriteString("\n")
	}
	if len(report.Invalid) > 0 {
		fmt.Fprintf(&b, "\nNot scored, because the held-out tests disagree with the case's label: %s\n",
			strings.Join(report.Invalid, ", "))
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("writing the benchmark table: %w", err)
	}
	return nil
}

func cell(result candidateResult, arm string) string {
	i := slices.IndexFunc(result.Arms, func(a armResult) bool { return a.Arm == arm })
	if i < 0 {
		return "not run"
	}
	a := result.Arms[i]
	text := a.Outcome
	if len(a.Requirements) > 0 {
		text += fmt.Sprintf(" (%d met, %d violated, %d unverifiable)",
			a.Requirements["met"], a.Requirements["violated"], a.Requirements["unverifiable"])
	}
	return text
}
