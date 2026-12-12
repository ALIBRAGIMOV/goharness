package evidence_test

import (
	"strconv"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
)

// A finding keeps its fingerprint when a measurement in its message moves: a
// function over the complexity budget at 27 and at 30 is one finding. A
// different rule, file or package is a different finding.
//
//goharness:requirement FINGERPRINT-IGNORES-MEASUREMENTS
//goharness:source docs/admission-model.md, "Identity a producer states"
func FuzzFingerprintIgnoresMeasurements(f *testing.F) {
	f.Add("F has cyclomatic complexity ", uint16(27), uint16(30), ", over the budget")
	f.Fuzz(func(t *testing.T, before string, first, second uint16, after string) {
		one := evidence.Fingerprint("GH-CX-001", "a.go", "p", before+strconv.Itoa(int(first))+after, 0)
		two := evidence.Fingerprint("GH-CX-001", "a.go", "p", before+strconv.Itoa(int(second))+after, 0)
		if one != two {
			t.Fatalf("the fingerprint moved from %s to %s when %d became %d in %q", one, two, first, second, before+"N"+after)
		}
		if other := evidence.Fingerprint("GH-CX-002", "a.go", "p", before+strconv.Itoa(int(first))+after, 0); other == one {
			t.Fatalf("two rules share the fingerprint %s", one)
		}
		if moved := evidence.Fingerprint("GH-CX-001", "b.go", "p", before+strconv.Itoa(int(first))+after, 0); moved == one {
			t.Fatalf("two files share the fingerprint %s", one)
		}
	})
}
