package flow

import (
	"testing"

	"golang.org/x/tools/go/packages"
)

// TestAnUnreadableImportIsTheToolsFaultNotTheCodes separates the two reasons a
// package has no types. A source error is the compiler's finding and the
// package is skipped; export data the reader cannot decode is this build
// failing, and it has to stop the analysis rather than shrink it to nothing.
func TestAnUnreadableImportIsTheToolsFaultNotTheCodes(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		msg  string
		tool bool
	}{
		"a newer export data format": {`could not import crypto/rand (reading /cache/bd-d: internal error in importing "crypto/rand" (cannot decode "crypto/rand", export data version 5 is greater than maximum supported version 4); please report an issue)`, true},
		"an undefined name":          {"undefined: answer", false},
		"a missing package":          {`could not import example.com/gone (no required module provides package)`, false},
	}
	for name, c := range cases {
		_, got := unreadableImport(&packages.Package{Errors: []packages.Error{{Msg: c.msg, Kind: packages.TypeError}}})
		if got != c.tool {
			t.Errorf("%s: unreadableImport = %t, want %t", name, got, c.tool)
		}
	}
}

func TestAFindingWithoutReturnLinesStillReads(t *testing.T) {
	t.Parallel()
	if got := (Finding{Kind: KindFile, Function: "F"}).Message(); got != "file opened here is not closed on a path that returns; other paths through F release it" {
		t.Errorf("Message = %q", got)
	}
}
