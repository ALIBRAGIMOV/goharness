package evaluate

import "testing"

// TestOnlyTheBinarysOwnLineConfirms holds the rule a pass rests on: the line
// has to carry this build's value and an exit code of zero, and it is taken
// out of the output so that it is never part of what a transcript compares.
func TestOnlyTheBinarysOwnLineConfirms(t *testing.T) {
	t.Parallel()
	bin := binary{token: "TOKEN"}
	cases := map[string]struct {
		stdout string
		rest   string
		ok     bool
	}{
		"the line after a finished run": {"out\n\x16PASS\n\ngoharness:confirm TOKEN 0\n", "out\n\x16PASS\n", true},
		"output that ended mid-line":    {"partial\ngoharness:confirm TOKEN 0\n", "partial\n", true},
		"a failing exit code":           {"\x16PASS\n\ngoharness:confirm TOKEN 1\n", "\x16PASS\n", false},
		"another build's value":         {"\x16PASS\n\ngoharness:confirm OTHER 0\n", "\x16PASS\n\ngoharness:confirm OTHER 0\n", false},
		"no line at all":                {"\x16PASS\n", "\x16PASS\n", false},
		"the value without the line":    {"TOKEN 0\n", "TOKEN 0\n", false},
		"a code with a tail":            {"\ngoharness:confirm TOKEN 0 or so\n", "\n", false},
	}
	for name, c := range cases {
		rest, ok := bin.confirmed(c.stdout)
		if rest != c.rest || ok != c.ok {
			t.Errorf("%s: confirmed(%q) = %q, %t; want %q, %t", name, c.stdout, rest, ok, c.rest, c.ok)
		}
	}
	if rest, ok := (binary{}).confirmed("anything"); rest != "anything" || !ok {
		t.Errorf("a binary that holds none of the candidate = %q, %t; want its output untouched and nothing to wait for", rest, ok)
	}
}

// TestAProcessThatFailedIsNeverCountedAsPassing holds the count of runs to the
// process's exit code: a result line says a run passed, and the exit code says
// whether the process that printed it did.
func TestAProcessThatFailedIsNeverCountedAsPassing(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		passed, failed int
		finished       bool
		exit           int
		runs, failures int
	}{
		"every run passed":                   {3, 0, true, 0, 3, 0},
		"one run failed":                     {2, 1, true, 1, 3, 1},
		"died inside the second run":         {1, 0, false, 2, 2, 1},
		"died before any run":                {0, 0, false, 2, 1, 1},
		"passed and failed on the way out":   {3, 0, true, 1, 3, 3},
		"ran nothing and failed on the way":  {0, 0, true, 1, 1, 1},
		"printed a failure and exited clean": {1, 1, true, 0, 2, 1},
	}
	for name, c := range cases {
		runs, failures := counted(c.passed, c.failed, c.finished, c.exit)
		if runs != c.runs || failures != c.failures {
			t.Errorf("%s: %d run(s) with %d failure(s), want %d with %d", name, runs, failures, c.runs, c.failures)
		}
	}
}
